use ml_kem::kem::Decapsulate;
use ml_kem::{
    kem::{DecapsulationKey, Encapsulate, EncapsulationKey},
    EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params,
};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::crypto::*;

/// A wrapper for a buffer the size of a ml_kem secret key.
pub type CrateMlKem1024PrivateKey = Zeroizing<[u8; 3168]>;
impl<Rng: RngCore + CryptoRng> MlKem1024PrivateKey<Rng> for CrateMlKem1024PrivateKey {
    fn generate(rng: &mut Rng) -> (Self, [u8; ML_KEM_PUBLIC_KEY_SIZE]) {
        let (secret, public) = MlKem1024::generate(rng);

        (Zeroizing::new(secret.as_bytes().0), public.as_bytes().0)
    }

    fn encapsulate(
        rng: &mut Rng,
        public_key: &[u8; ML_KEM_PUBLIC_KEY_SIZE],
        plaintext_out: &mut [u8; ML_KEM_PLAINTEXT_SIZE],
    ) -> Option<[u8; ML_KEM_CIPHERTEXT_SIZE]> {
        let ek = EncapsulationKey::<MlKem1024Params>::from_bytes(public_key.into());
        let (ct, k_send) = ek.encapsulate(rng).ok()?;
        *plaintext_out = k_send.into();
        Some(ct.into())
    }

    fn decapsulate(
        &self,
        ciphertext: &[u8; ML_KEM_CIPHERTEXT_SIZE],
        plaintext_out: &mut [u8; ML_KEM_PLAINTEXT_SIZE],
    ) -> bool {
        let dk =
            DecapsulationKey::<MlKem1024Params>::from_bytes(self.as_slice().try_into().unwrap());
        if let Ok(result) = dk.decapsulate(ciphertext.into()) {
            *plaintext_out = result.into();
            true
        } else {
            false
        }
    }
}
