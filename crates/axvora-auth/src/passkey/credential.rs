//! A registered passkey credential.

use std::fmt;

use super::{PasskeyError, PublicKey, counter_ok};

const CREDENTIAL_ID_MIN_BYTES: usize = 16;
const CREDENTIAL_ID_MAX_BYTES: usize = 1023;
const USER_HANDLE_MAX_BYTES: usize = 64;
const TENANT_MAX_BYTES: usize = 255;

/// A credential bound to one tenant and user handle.
///
/// The credential ID, user handle, and tenant are never printed; only their
/// presence or length appears in `Debug`.
#[derive(Clone)]
pub struct PasskeyCredential {
    tenant: Option<String>,
    user_handle: Vec<u8>,
    credential_id: Vec<u8>,
    public_key: PublicKey,
    sign_count: u32,
    user_verified: bool,
}

impl PasskeyCredential {
    /// Validates and stores a credential. `sign_count` is the counter from
    /// the registration ceremony (often zero).
    pub fn new(
        tenant: Option<String>,
        user_handle: Vec<u8>,
        credential_id: Vec<u8>,
        public_key: PublicKey,
        sign_count: u32,
        user_verified: bool,
    ) -> Result<Self, PasskeyError> {
        if !valid_tenant(tenant.as_deref())
            || user_handle.is_empty()
            || user_handle.len() > USER_HANDLE_MAX_BYTES
            || !(CREDENTIAL_ID_MIN_BYTES..=CREDENTIAL_ID_MAX_BYTES).contains(&credential_id.len())
        {
            return Err(PasskeyError::InvalidCredential);
        }
        Ok(Self {
            tenant,
            user_handle,
            credential_id,
            public_key,
            sign_count,
            user_verified,
        })
    }

    pub fn tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    pub fn user_handle(&self) -> &[u8] {
        &self.user_handle
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub fn sign_count(&self) -> u32 {
        self.sign_count
    }

    pub fn user_verified(&self) -> bool {
        self.user_verified
    }

    /// True when the credential belongs to exactly this tenant scope.
    pub fn matches_tenant(&self, tenant: Option<&str>) -> bool {
        self.tenant.as_deref() == tenant
    }

    /// Applies an assertion counter after verification. A regression is
    /// rejected and leaves the stored value unchanged.
    pub fn update_sign_count(&mut self, observed: u32) -> Result<(), PasskeyError> {
        counter_ok(self.sign_count, observed)?;
        if observed > self.sign_count {
            self.sign_count = observed;
        }
        Ok(())
    }
}

impl fmt::Debug for PasskeyCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasskeyCredential")
            .field("tenant", &self.tenant.as_ref().map(|_| "[REDACTED]"))
            .field("user_handle", &"[REDACTED]")
            .field("credential_id_len", &self.credential_id.len())
            .field("public_key", &self.public_key)
            .field("sign_count", &self.sign_count)
            .field("user_verified", &self.user_verified)
            .finish()
    }
}

fn valid_tenant(tenant: Option<&str>) -> bool {
    tenant.is_none_or(|value| !value.is_empty() && value.len() <= TENANT_MAX_BYTES)
}
