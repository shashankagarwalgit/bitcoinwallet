import * as ecc from '@bitcoinerlab/secp256k1';
import * as bitcoin from 'bitcoinjs-lib';
import { BIP32Factory } from 'bip32';
import { ECPairFactory } from 'ecpair';

// Initialize bitcoinjs-lib v7 ECC backend once across the entire process
bitcoin.initEccLib(ecc);

export const bip32 = BIP32Factory(ecc);
export const ECPair = ECPairFactory(ecc);
export { ecc, bitcoin };

// secp256k1 domain parameters (SEC 2 v2.0)
export const SECP256K1_PARAMS = {
  curve: 'secp256k1',
  equation: 'y^2 = x^3 + 7 (mod p)',
  p: 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f',
  a: '0',
  b: '7',
  Gx: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
  Gy: '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
  n: 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
  h: 1,
  fieldBits: 256,
  securityBits: 128,
};

export const SECP256K1_N = BigInt('0x' + SECP256K1_PARAMS.n);
export const SECP256K1_P = BigInt('0x' + SECP256K1_PARAMS.p);

/**
 * Unspendable NUMS (Nothing Up My Sleeve) internal key defined in BIP-341 for script-path-only Taproot.
 * H = lift_x(0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)
 */
export const BIP341_NUMS_INTERNAL_KEY_HEX =
  '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0';
