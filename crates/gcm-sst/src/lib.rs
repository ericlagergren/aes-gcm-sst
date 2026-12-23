#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![cfg_attr(not(any(test, feature = "std")), no_std)]

mod gcm;
pub mod rust_crypto;
#[doc(hidden)]
pub mod testing;
mod tests;

pub use gcm::*;
pub use typenum;
