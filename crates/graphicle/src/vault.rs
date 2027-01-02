//! Workspace-bound authenticated encryption for provider secrets. The key is
//! the device key file `vault.key`, unless an installed extension holds it
//! ([`crate::extension::Extension::vault_key`]).
use crate::{
    Error, Result, id, now,
    store::{Store, authorize_hash, invalidate, read_scope},
    string,
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use graphicle_store::secrets::{Authority, OAuthStore, SealedSecret, SecretStore};
use graphicle_store_sql::secrets::SqlVault;
use rand::{RngCore, rngs::OsRng};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    sync::Arc,
};

const MAX_WORKSPACE_SECRETS: usize = 256;

struct ZeroizingKey([u8; 32]);

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: `byte` is a valid, aligned mutable reference to element memory in `self.0`.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: `byte` is a valid, aligned mutable reference to element memory in `self.0`.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn local_vault_key(path: &std::path::Path) -> Result<Option<[u8; 32]>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != 32 {
        return Err(Error::bad("Invalid local vault key"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::bad("Vault key permissions must be owner-only"));
        }
    }
    let mut key = ZeroizingKey([0u8; 32]);
    file.read_exact(&mut key.0)?;
    Ok(Some(key.0))
}

impl Store {
    pub(crate) fn vault(&self) -> SqlVault {
        SqlVault::new(
            self.pool.clone(),
            Arc::new(|db, workspace, hash, permission| {
                authorize_hash(db, workspace, hash, permission)
                    .map(|principal| principal.credential)
                    .map_err(Into::into)
            }),
            Arc::new(|db, repository| invalidate(db, repository).map_err(Into::into)),
        )
    }
    pub(crate) fn authority(&self, token: &str, permission: &str) -> Result<Authority> {
        if token.len() > 512 {
            return Err(Error::denied());
        }
        Ok(Authority {
            principal_hash: graphicle_memory::text::sha256(token.as_bytes()),
            permission: permission.into(),
        })
    }
    fn vault_key(&self) -> Result<[u8; 32]> {
        // An extension that holds the key answers for it, errors included.
        if let Some(key) = crate::extension::installed().vault_key(self) {
            return key;
        }
        let path = self.directory.join("vault.key");
        if let Some(key) = local_vault_key(&path)? {
            return Ok(key);
        }
        let mut temporary = tempfile::NamedTempFile::new_in(&*self.directory)?;
        let mut new_key = ZeroizingKey([0u8; 32]);
        OsRng.fill_bytes(&mut new_key.0);
        temporary.write_all(&new_key.0)?;
        temporary.as_file().sync_all()?;
        match temporary.persist_noclobber(&path) {
            Ok(_) => Ok(new_key.0),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
                local_vault_key(&path)?
                    .ok_or_else(|| Error::from(std::io::Error::from(std::io::ErrorKind::NotFound)))
            }
            Err(e) => Err(e.error.into()),
        }
    }
    pub fn save_secret(&self, workspace: &str, name: &str, value: &str) -> Result<String> {
        let counted = !name.starts_with("oauth-verifier:") && !name.starts_with("oauth-config:");
        self.seal_secret(workspace, name, value, counted)
    }
    /// [`Store::save_secret`] for a value that takes the place of a stored
    /// one, which its caller deletes next: the workspace's credential limit
    /// does not apply. The provider has issued the new token by now, and may
    /// have ended the old one, so refusing it would lose the connection.
    pub(crate) fn renew_secret(&self, workspace: &str, name: &str, value: &str) -> Result<String> {
        self.seal_secret(workspace, name, value, false)
    }
    fn seal_secret(
        &self,
        workspace: &str,
        name: &str,
        value: &str,
        counted: bool,
    ) -> Result<String> {
        if value.is_empty() || value.len() > 32768 {
            return Err(Error::bad("Credential must contain 1–32768 bytes"));
        }
        let identifier = id();
        let key = ZeroizingKey(self.vault_key()?);
        let cipher =
            Aes256Gcm::new_from_slice(&key.0).map_err(|_| Error::bad("Vault key invalid"))?;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        // Frozen AEAD associated data: stored credentials are sealed with it, so
        // changing it makes them undecryptable. `secret` opens with the same value.
        let aad = format!("Graphicle/v1/{workspace}/{identifier}/{name}");
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: value.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| Error::bad("Credential encryption failed"))?;
        let sealed = SealedSecret {
            id: identifier.clone(),
            name: name.to_string(),
            ciphertext: ciphertext.into(),
            nonce: nonce.to_vec().into(),
        };
        if counted {
            if !self
                .vault()
                .put_within(workspace, &sealed, &now(), MAX_WORKSPACE_SECRETS)?
            {
                return Err(Error::bad("Workspace credential limit reached"));
            }
        } else {
            self.vault().put(workspace, &sealed, &now())?;
        }
        Ok(identifier)
    }
    pub fn secret(&self, workspace: &str, identifier: &str) -> Result<String> {
        let sealed = self
            .vault()
            .get(workspace, identifier)?
            .ok_or_else(|| Error::bad("Stored credential is unavailable"))?;
        let (name, bytes, nonce) = (sealed.name, sealed.ciphertext.0, sealed.nonce.0);
        if nonce.len() != 12 {
            return Err(Error::bad("Credential integrity check failed"));
        }
        let key = ZeroizingKey(self.vault_key()?);
        let cipher =
            Aes256Gcm::new_from_slice(&key.0).map_err(|_| Error::bad("Vault key invalid"))?;
        // Frozen AEAD associated data: the value the credential was sealed with
        // above; changing it makes stored credentials undecryptable.
        let aad = format!("Graphicle/v1/{workspace}/{identifier}/{name}");
        let plain = ZeroizingBytes(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &bytes,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| Error::bad("Credential integrity check failed"))?,
        );
        std::str::from_utf8(&plain.0)
            .map(|text| text.to_owned())
            .map_err(|_| Error::bad("Credential encoding invalid"))
    }
    pub(crate) fn upsert_named_secret(
        &self,
        by: &Authority,
        workspace: &str,
        name: &str,
        value: &str,
    ) -> Result<()> {
        if value.is_empty() || value.len() > 32768 {
            return Err(Error::bad("Configuration exceeds secret limits"));
        }
        let identifier = id();
        let key = ZeroizingKey(self.vault_key()?);
        let cipher =
            Aes256Gcm::new_from_slice(&key.0).map_err(|_| Error::bad("Vault key invalid"))?;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let aad = format!("Graphicle/v1/{workspace}/{identifier}/{name}");
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: value.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| Error::bad("Credential encryption failed"))?;
        self.vault().replace_named(
            by,
            workspace,
            &SealedSecret {
                id: identifier,
                name: name.to_string(),
                ciphertext: ciphertext.into(),
                nonce: nonce.to_vec().into(),
            },
            &now(),
        )?;
        Ok(())
    }
    pub(crate) fn list_named_secrets(
        &self,
        workspace: &str,
        prefix: &str,
    ) -> Result<Vec<(String, String)>> {
        let key = ZeroizingKey(self.vault_key()?);
        let cipher =
            Aes256Gcm::new_from_slice(&key.0).map_err(|_| Error::bad("Vault key invalid"))?;
        let mut out = Vec::new();
        for sealed in self.vault().named(workspace, prefix)? {
            if sealed.nonce.0.len() != 12 {
                return Err(Error::bad("Credential integrity check failed"));
            }
            let aad = format!("Graphicle/v1/{workspace}/{}/{}", sealed.id, sealed.name);
            let plain = ZeroizingBytes(
                cipher
                    .decrypt(
                        Nonce::from_slice(&sealed.nonce.0),
                        Payload {
                            msg: &sealed.ciphertext.0,
                            aad: aad.as_bytes(),
                        },
                    )
                    .map_err(|_| Error::bad("Credential integrity check failed"))?,
            );
            let text = std::str::from_utf8(&plain.0)
                .map(|t| t.to_owned())
                .map_err(|_| Error::bad("Credential encoding invalid"))?;
            out.push((sealed.name, text));
        }
        Ok(out)
    }
    pub fn put_credential(&self, workspace: &str, token: &str, args: &Value) -> Result<Value> {
        self.read_as(&read_scope(workspace, token, "admin"), |_, _| Ok(()))?;
        let name = string(args, "name", 100)?;
        if name.starts_with("oauth-verifier:") || name.starts_with("oauth-config:") {
            return Err(Error::bad("Reserved credential name prefix"));
        }
        let identifier = self.save_secret(workspace, name, string(args, "value", 32768)?)?;
        // Revalidate after writing; a concurrently revoked caller cannot use the result.
        if self
            .read_as(&read_scope(workspace, token, "admin"), |_, _| Ok(()))
            .is_err()
        {
            self.vault().delete(&[&identifier])?;
            return Err(Error::denied());
        }
        Ok(json!({"id":identifier,"credential_ref":format!("secret:{identifier}"),"stored":true}))
    }
    pub fn list_credentials(&self, workspace: &str, token: &str) -> Result<Value> {
        self.read_as(&read_scope(workspace, token, "admin"), |_, _| Ok(()))?;
        Ok(json!(self.vault().list(workspace)?))
    }
    pub fn remove_credential(&self, workspace: &str, token: &str, args: &Value) -> Result<Value> {
        self.write_as(&read_scope(workspace, token, "admin"), |_, _| Ok(()))?;
        let reference = string(args, "credential_ref", 100)?;
        let identifier = reference
            .strip_prefix("secret:")
            .ok_or_else(|| Error::bad("Expected stored credential reference"))?;
        let removal =
            self.vault()
                .remove(&self.authority(token, "admin")?, workspace, identifier)?;
        Ok(json!({"removed":removal.removed}))
    }
    /// The credential a workspace's setting refers to ([`saved`]). The name of
    /// an environment variable is refused, also in a setting stored before.
    pub fn resolve_credential(&self, workspace: &str, reference: &str) -> Result<String> {
        if let Some(identifier) = reference.strip_prefix("secret:") {
            return self.secret(workspace, identifier);
        }
        if let Some(identifier) = reference.strip_prefix("oauth:") {
            let account = self
                .vault()
                .account(workspace, identifier, true)?
                .ok_or_else(|| Error::bad("Connected account is unavailable"))?;
            if account
                .expires_at
                .as_deref()
                .is_some_and(|t| t < now().as_str())
            {
                return Err(Error::bad(
                    "Connected account token expired; refresh the account",
                ));
            }
            return self.secret(workspace, &account.token_secret);
        }
        Err(Error::bad(NOT_SAVED))
    }
}

/// What a reference to anything but a saved credential is answered with.
pub const NOT_SAVED: &str = "This is not a saved credential. Save it under Connections (or with credential.store) and use its secret: reference. The name of an environment variable counts only in the configuration file of whoever runs Graphicle";

/// Whether `reference` names a credential of a workspace: one saved in its
/// vault (`secret:ID`) or a connected account (`oauth:ID`). Only these are
/// taken from a workspace's own settings, which name the address the
/// credential is sent to as well: a variable of this process's environment
/// belongs to whoever runs it, not to the workspace.
pub fn saved(reference: &str) -> bool {
    reference.starts_with("secret:") || reference.starts_with("oauth:")
}

/// The value of the environment variable `name`, for a reference that comes
/// from the configuration of whoever runs this process, never for one that a
/// workspace stored ([`saved`]).
pub fn environment(name: &str) -> Result<String> {
    if name.is_empty()
        || name.len() > 100
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err(Error::bad("Invalid credential reference"));
    }
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| Error::bad("Credential is unavailable; add it in Connections"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        collections::BTreeSet,
        ffi::OsString,
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };

    struct PermissionGuard {
        path: PathBuf,
        permissions: fs::Permissions,
    }

    impl PermissionGuard {
        fn make_read_only(path: &Path) -> Self {
            let permissions = fs::metadata(path).unwrap().permissions();
            fs::set_permissions(path, fs::Permissions::from_mode(0o500)).unwrap();
            Self {
                path: path.to_owned(),
                permissions,
            }
        }
    }

    impl Drop for PermissionGuard {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.path, self.permissions.clone());
        }
    }

    fn entries(path: &Path) -> BTreeSet<OsString> {
        fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }

    #[test]
    fn an_existing_vault_key_is_read_from_a_directory_that_cannot_be_written() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(directory.path()).unwrap();
        let workspace = store.create_workspace("Read-only vault").unwrap();
        let workspace = workspace["id"].as_str().unwrap();
        store
            .save_secret(workspace, "model key", "saved value")
            .unwrap();
        let saved = fs::read(directory.path().join("vault.key")).unwrap();
        let before = entries(directory.path());

        // Check that an existing vault.key is read without creating anything in
        // a data folder that cannot be written, as on read-only media served by
        // `--read-only`. This calls `vault_key` directly; it does not use
        // `Store::secret` or toggle read-only mode.
        let _permissions = PermissionGuard::make_read_only(directory.path());
        let error = fs::File::create(directory.path().join("write-probe"))
            .expect_err("the directory must be unwritable for this test; running as root?");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "the directory must be unwritable for this test; running as root?"
        );
        assert_eq!(store.vault_key().unwrap().as_slice(), saved.as_slice());
        assert_eq!(entries(directory.path()), before);
    }
}
