// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library CryptoLib {
    error InvalidSignatureLength();
    error InvalidSignatureS();
    error InvalidSignatureV();
    error ZeroSigner();
    error UnsupportedDecimals(uint8 decimals);

    uint256 internal constant SECP256K1N_HALF =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    function recover(bytes32 digest, bytes memory signature) internal pure returns (address signer) {
        if (signature.length != 65) revert InvalidSignatureLength();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(signature, 0x20))
            s := mload(add(signature, 0x40))
            v := byte(0, mload(add(signature, 0x60)))
        }
        if (uint256(s) > SECP256K1N_HALF) revert InvalidSignatureS();
        if (v != 27 && v != 28) revert InvalidSignatureV();

        signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert ZeroSigner();
    }

    function toTypedDataHash(bytes32 domainSeparator, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    /// @notice Normalize 6-to-18 decimal token amounts into 6-decimal USD base (P-04)
    function normalizeTo6Decimals(uint256 amount, uint8 decimals) internal pure returns (uint256) {
        if (decimals == 6) return amount;
        if (decimals > 6 && decimals <= 18) {
            return amount / (10 ** (decimals - 6));
        }
        if (decimals < 6) {
            return amount * (10 ** (6 - decimals));
        }
        revert UnsupportedDecimals(decimals);
    }
}
