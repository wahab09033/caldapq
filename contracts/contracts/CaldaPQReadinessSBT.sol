// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ICaldaPQVaultAuth, IPQVerifierAdapter} from "./interfaces/ICaldaPQ.sol";

interface ICaldaPQRegistryRead {
    function isRegisteredVault(address vault) external view returns (bool);
}

/**
 * @title CaldaPQReadinessSBT
 * @notice Non-upgradeable, zero-admin ERC-721 + ERC-5192 Soulbound Token on X Layer.
 *         Every minted token requires live dual proof-of-possession verified against X Layer's
 *         native post-quantum precompiles:
 *           - ML-DSA-65 (FIPS 204): 0x786C...0100
 *           - SLH-DSA-SHA2-128s (FIPS 205): 0x786C...0101
 *         Tokens are permanently locked (non-transferable) and render 100% onchain SVG metadata.
 *         Holders who deploy a matching immutable CaldaPQVault can upgrade their tier onchain
 *         to IMMUTABLE_VAULT_GUARDIAN via cryptographic key-hash verification.
 */
contract CaldaPQReadinessSBT {
    bytes32 public constant SBT_DOMAIN = keccak256("CALDAPQ_READINESS_SBT_V1");
    bytes32 public constant SBT_VAULT_LINK_DOMAIN = keccak256("CALDAPQ_READINESS_SBT_LINK_V1");
    bytes4 private constant INTERFACE_ERC165 = 0x01ffc9a7;
    bytes4 private constant INTERFACE_ERC721 = 0x80ac58cd;
    bytes4 private constant INTERFACE_ERC721_METADATA = 0x5b5e139f;
    bytes4 private constant INTERFACE_ERC5192 = 0xb45a3c0e;

    enum ReadinessTier {
        NONE,
        DUAL_PQ_KEY_VERIFIED,
        IMMUTABLE_VAULT_GUARDIAN
    }

    struct ReadinessRecord {
        address holder;
        bytes32 mlDsaPubKeyHash;
        bytes32 slhDsaPubKey;
        address linkedVault;
        uint64 mintedAt;
        uint64 upgradedAt;
        ReadinessTier tier;
    }

    string public constant name = "CaldaPQ Quantum-Ready SBT";
    string public constant symbol = "CPQ-SBT";

    IPQVerifierAdapter public immutable verifier;
    ICaldaPQRegistryRead public immutable registry;

    uint256 public totalSupply;

    mapping(uint256 => address) private _owners;
    mapping(address => uint256) public tokenOf;
    mapping(uint256 => ReadinessRecord) private _records;
    mapping(bytes32 => bool) public mlDsaFingerprintUsed;
    mapping(bytes32 => bool) public slhDsaKeyUsed;
    mapping(address => bool) public vaultAlreadyLinked;

    error ZeroAddress();
    error AlreadyMinted();
    error PQKeyAlreadyClaimed();
    error InvalidMlDsaProof();
    error InvalidSlhDsaProof();
    error TokenDoesNotExist();
    error SoulboundTokenNonTransferable();
    error VaultNotRegistered();
    error VaultKeyMismatch();
    error VaultAlreadyLinked();
    error AlreadyUpgraded();

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Locked(uint256 tokenId);
    event PQReadinessMinted(
        uint256 indexed tokenId,
        address indexed holder,
        bytes32 indexed mlDsaPubKeyHash,
        bytes32 slhDsaPubKey
    );
    event PQReadinessVaultLinked(
        uint256 indexed tokenId,
        address indexed holder,
        address indexed vault
    );

    constructor(address _verifier, address _registry) {
        if (_verifier == address(0) || _registry == address(0)) revert ZeroAddress();
        verifier = IPQVerifierAdapter(_verifier);
        registry = ICaldaPQRegistryRead(_registry);
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return
            interfaceId == INTERFACE_ERC165 ||
            interfaceId == INTERFACE_ERC721 ||
            interfaceId == INTERFACE_ERC721_METADATA ||
            interfaceId == INTERFACE_ERC5192;
    }

    function balanceOf(address owner) external view returns (uint256) {
        if (owner == address(0)) revert ZeroAddress();
        return tokenOf[owner] == 0 ? 0 : 1;
    }

    function ownerOf(uint256 tokenId) public view returns (address owner) {
        owner = _owners[tokenId];
        if (owner == address(0)) revert TokenDoesNotExist();
    }

    function locked(uint256 tokenId) external view returns (bool) {
        if (_owners[tokenId] == address(0)) revert TokenDoesNotExist();
        return true;
    }

    function getReadinessRecord(uint256 tokenId) external view returns (ReadinessRecord memory) {
        if (_owners[tokenId] == address(0)) revert TokenDoesNotExist();
        return _records[tokenId];
    }

    function getHolderRecord(address holder)
        external
        view
        returns (uint256 tokenId, ReadinessRecord memory record)
    {
        tokenId = tokenOf[holder];
        if (tokenId != 0) {
            record = _records[tokenId];
        }
    }

    /**
     * @notice Compute the canonical 32-byte dual-PQ mint challenge bound to chain, SBT contract,
     *         holder address, and both post-quantum public keys.
     */
    function computeMintChallenge(
        address holder,
        bytes32 mlDsaPubKeyHash,
        bytes32 slhDsaPubKeyHash
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    SBT_DOMAIN,
                    block.chainid,
                    address(this),
                    holder,
                    mlDsaPubKeyHash,
                    slhDsaPubKeyHash
                )
            );
    }

    /**
     * @notice Mint a non-transferable CaldaPQ Quantum-Ready SBT by proving live possession of
     *         both an ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205) keypair against
     *         X Layer's native precompiles.
     */
    function mintWithPQProof(
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaPubKey,
        bytes calldata slhDsaSig
    ) external returns (uint256 tokenId) {
        if (tokenOf[msg.sender] != 0) revert AlreadyMinted();
        if (slhDsaPubKey.length != 32) revert InvalidSlhDsaProof();

        bytes32 mlHash = keccak256(mlDsaPubKey);
        bytes32 slhHash = keccak256(slhDsaPubKey);
        bytes32 slhRaw = bytes32(slhDsaPubKey);

        if (mlDsaFingerprintUsed[mlHash] || slhDsaKeyUsed[slhRaw]) {
            revert PQKeyAlreadyClaimed();
        }

        bytes32 challenge = computeMintChallenge(msg.sender, mlHash, slhHash);
        bytes memory msgBytes = abi.encodePacked(challenge);

        if (!verifier.verifyMlDsa(mlDsaPubKey, msgBytes, mlDsaSig)) {
            revert InvalidMlDsaProof();
        }
        if (!verifier.verifySlhDsa(slhDsaPubKey, msgBytes, slhDsaSig)) {
            revert InvalidSlhDsaProof();
        }

        mlDsaFingerprintUsed[mlHash] = true;
        slhDsaKeyUsed[slhRaw] = true;

        tokenId = ++totalSupply;
        _owners[tokenId] = msg.sender;
        tokenOf[msg.sender] = tokenId;
        _records[tokenId] = ReadinessRecord({
            holder: msg.sender,
            mlDsaPubKeyHash: mlHash,
            slhDsaPubKey: slhRaw,
            linkedVault: address(0),
            mintedAt: uint64(block.timestamp),
            upgradedAt: 0,
            tier: ReadinessTier.DUAL_PQ_KEY_VERIFIED
        });

        emit Transfer(address(0), msg.sender, tokenId);
        emit Locked(tokenId);
        emit PQReadinessMinted(tokenId, msg.sender, mlHash, slhRaw);
    }

    /**
     * @notice Compute the canonical 32-byte dual-PQ challenge for linking/upgrading an SBT
     *         to a factory-registered CaldaPQVault whose keys differ from (e.g., rotated after)
     *         the SBT's initial mint keys.
     */
    function computeVaultLinkChallenge(
        address holder,
        address vault,
        bytes32 mlDsaPubKeyHash,
        bytes32 slhDsaPubKeyHash
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    SBT_VAULT_LINK_DOMAIN,
                    block.chainid,
                    address(this),
                    holder,
                    vault,
                    mlDsaPubKeyHash,
                    slhDsaPubKeyHash
                )
            );
    }

    /**
     * @notice Upgrade an existing SBT to IMMUTABLE_VAULT_GUARDIAN by linking a factory-registered
     *         CaldaPQVault whose onchain ML-DSA-65 + SLH-DSA-128s keys match this SBT's verified keys.
     */
    function linkVerifiedVault(address vault) external {
        uint256 tokenId = tokenOf[msg.sender];
        if (tokenId == 0) revert TokenDoesNotExist();
        ReadinessRecord storage rec = _records[tokenId];
        if (rec.linkedVault != address(0)) revert AlreadyUpgraded();
        if (!registry.isRegisteredVault(vault)) revert VaultNotRegistered();
        if (vaultAlreadyLinked[vault]) revert VaultAlreadyLinked();

        ICaldaPQVaultAuth v = ICaldaPQVaultAuth(vault);
        if (v.mlDsaPubKeyHash() != rec.mlDsaPubKeyHash || v.slhDsaPubKey() != rec.slhDsaPubKey) {
            revert VaultKeyMismatch();
        }

        vaultAlreadyLinked[vault] = true;
        rec.linkedVault = vault;
        rec.upgradedAt = uint64(block.timestamp);
        rec.tier = ReadinessTier.IMMUTABLE_VAULT_GUARDIAN;

        emit PQReadinessVaultLinked(tokenId, msg.sender, vault);
    }

    /**
     * @notice Upgrade an existing SBT to IMMUTABLE_VAULT_GUARDIAN by proving live dual-PQ
     *         possession (ML-DSA-65 + SLH-DSA-128s) of a factory-registered CaldaPQVault's keys.
     *         Handles rotated vault credentials or vaults deployed with fresh PQ keys after SBT mint
     *         while enforcing strict anti-Sybil uniqueness and zero admin override.
     */
    function linkVerifiedVaultWithProof(
        address vault,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaPubKey,
        bytes calldata slhDsaSig
    ) external {
        uint256 tokenId = tokenOf[msg.sender];
        if (tokenId == 0) revert TokenDoesNotExist();
        ReadinessRecord storage rec = _records[tokenId];
        if (rec.linkedVault != address(0)) revert AlreadyUpgraded();
        if (!registry.isRegisteredVault(vault)) revert VaultNotRegistered();
        if (vaultAlreadyLinked[vault]) revert VaultAlreadyLinked();
        if (slhDsaPubKey.length != 32) revert InvalidSlhDsaProof();

        bytes32 mlHash = keccak256(mlDsaPubKey);
        bytes32 slhHash = keccak256(slhDsaPubKey);
        bytes32 slhRaw = bytes32(slhDsaPubKey);

        ICaldaPQVaultAuth v = ICaldaPQVaultAuth(vault);
        if (v.mlDsaPubKeyHash() != mlHash || v.slhDsaPubKey() != slhRaw) {
            revert VaultKeyMismatch();
        }

        if (mlHash != rec.mlDsaPubKeyHash && mlDsaFingerprintUsed[mlHash]) {
            revert PQKeyAlreadyClaimed();
        }
        if (slhRaw != rec.slhDsaPubKey && slhDsaKeyUsed[slhRaw]) {
            revert PQKeyAlreadyClaimed();
        }

        bytes32 challenge = computeVaultLinkChallenge(msg.sender, vault, mlHash, slhHash);
        bytes memory msgBytes = abi.encodePacked(challenge);

        if (!verifier.verifyMlDsa(mlDsaPubKey, msgBytes, mlDsaSig)) {
            revert InvalidMlDsaProof();
        }
        if (!verifier.verifySlhDsa(slhDsaPubKey, msgBytes, slhDsaSig)) {
            revert InvalidSlhDsaProof();
        }

        mlDsaFingerprintUsed[mlHash] = true;
        slhDsaKeyUsed[slhRaw] = true;
        vaultAlreadyLinked[vault] = true;

        rec.mlDsaPubKeyHash = mlHash;
        rec.slhDsaPubKey = slhRaw;
        rec.linkedVault = vault;
        rec.upgradedAt = uint64(block.timestamp);
        rec.tier = ReadinessTier.IMMUTABLE_VAULT_GUARDIAN;

        emit PQReadinessVaultLinked(tokenId, msg.sender, vault);
    }

    // =========================================================================
    // ERC-5192 Soulbound Enforcement: All Transfers & Approvals Permanently Blocked
    // =========================================================================

    function approve(address, uint256) external pure {
        revert SoulboundTokenNonTransferable();
    }

    function setApprovalForAll(address, bool) external pure {
        revert SoulboundTokenNonTransferable();
    }

    function getApproved(uint256 tokenId) external view returns (address) {
        if (_owners[tokenId] == address(0)) revert TokenDoesNotExist();
        return address(0);
    }

    function isApprovedForAll(address, address) external pure returns (bool) {
        return false;
    }

    function transferFrom(address, address, uint256) external pure {
        revert SoulboundTokenNonTransferable();
    }

    function safeTransferFrom(address, address, uint256) external pure {
        revert SoulboundTokenNonTransferable();
    }

    function safeTransferFrom(address, address, uint256, bytes calldata) external pure {
        revert SoulboundTokenNonTransferable();
    }

    // =========================================================================
    // 100% Onchain SVG + Base64 Metadata (Zero External Storage Dependencies)
    // =========================================================================

    function tokenURI(uint256 tokenId) external view returns (string memory) {
        if (_owners[tokenId] == address(0)) revert TokenDoesNotExist();
        ReadinessRecord memory rec = _records[tokenId];

        bool isGuardian = rec.tier == ReadinessTier.IMMUTABLE_VAULT_GUARDIAN;
        string memory tierLabel = isGuardian
            ? "IMMUTABLE VAULT GUARDIAN"
            : "DUAL-PQ KEY VERIFIED";
        string memory accent = isGuardian ? "#34b371" : "#dfa26f";
        string memory mlPrefix = _toHexPrefix(rec.mlDsaPubKeyHash);
        string memory slhPrefix = _toHexPrefix(rec.slhDsaPubKey);
        string memory idStr = _toUintString(tokenId);
        string memory chainStr = _toUintString(block.chainid);

        string memory svg = string(
            abi.encodePacked(
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 360">',
                '<rect width="600" height="360" rx="24" fill="#110f0e"/>',
                '<rect x="14" y="14" width="572" height="332" rx="18" fill="none" stroke="',
                accent,
                '" stroke-width="1.5" stroke-opacity="0.65"/>',
                '<text x="36" y="56" fill="#dfa26f" font-family="monospace" font-size="13" letter-spacing="2">CALDAPQ // X LAYER CHAIN ',
                chainStr,
                "</text>",
                '<text x="36" y="106" fill="#faf5ee" font-family="Georgia,serif" font-size="34" font-weight="bold">Quantum-Ready SBT #',
                idStr,
                "</text>",
                '<rect x="36" y="128" width="290" height="30" rx="15" fill="',
                accent,
                '" fill-opacity="0.16" stroke="',
                accent,
                '" stroke-width="1"/>',
                '<text x="52" y="148" fill="',
                accent,
                '" font-family="monospace" font-size="13" font-weight="bold">',
                tierLabel,
                "</text>",
                '<text x="36" y="206" fill="#a89f96" font-family="monospace" font-size="12">ML-DSA-65 (FIPS 204 | 0x786C...0100)</text>',
                '<text x="36" y="226" fill="#faf5ee" font-family="monospace" font-size="14">',
                mlPrefix,
                "</text>",
                '<text x="36" y="266" fill="#a89f96" font-family="monospace" font-size="12">SLH-DSA-128s (FIPS 205 | 0x786C...0101)</text>',
                '<text x="36" y="286" fill="#faf5ee" font-family="monospace" font-size="14">',
                slhPrefix,
                "</text>",
                '<text x="36" y="328" fill="#8c837a" font-family="monospace" font-size="11">ERC-5192 SOULBOUND | NON-TRANSFERABLE | ZERO ADMIN CUSTODY</text>',
                "</svg>"
            )
        );

        string memory json = string(
            abi.encodePacked(
                '{"name":"CaldaPQ Quantum-Ready SBT #',
                idStr,
                '","description":"Non-transferable ERC-5192 proof of NIST ML-DSA-65 and SLH-DSA-SHA2-128s verification on X Layer native precompiles.",',
                '"attributes":[{"trait_type":"Tier","value":"',
                tierLabel,
                '"},{"trait_type":"Chain ID","value":"',
                chainStr,
                '"},{"trait_type":"Algorithms","value":"ML-DSA-65 + SLH-DSA-128s"},{"trait_type":"Soulbound","value":"ERC-5192 Locked"}],',
                '"image":"data:image/svg+xml;base64,',
                _base64(bytes(svg)),
                '"}'
            )
        );

        return string(abi.encodePacked("data:application/json;base64,", _base64(bytes(json))));
    }

    function _toHexPrefix(bytes32 value) private pure returns (string memory) {
        bytes16 alphabet = "0123456789abcdef";
        bytes memory out = new bytes(21);
        out[0] = "0";
        out[1] = "x";
        for (uint256 i = 0; i < 8; i++) {
            uint8 b = uint8(value[i]);
            out[2 + i * 2] = alphabet[b >> 4];
            out[3 + i * 2] = alphabet[b & 0x0f];
        }
        out[18] = ".";
        out[19] = ".";
        out[20] = ".";
        return string(out);
    }

    function _toUintString(uint256 value) private pure returns (string memory) {
        if (value == 0) return "0";
        uint256 temp = value;
        uint256 digits;
        while (temp != 0) {
            digits++;
            temp /= 10;
        }
        bytes memory buffer = new bytes(digits);
        while (value != 0) {
            digits -= 1;
            buffer[digits] = bytes1(uint8(48 + uint256(value % 10)));
            value /= 10;
        }
        return string(buffer);
    }

    function _base64(bytes memory data) private pure returns (string memory) {
        bytes memory table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        uint256 len = data.length;
        if (len == 0) return "";
        uint256 encodedLen = 4 * ((len + 2) / 3);
        bytes memory result = new bytes(encodedLen);
        uint256 i = 0;
        uint256 j = 0;
        while (i < len) {
            uint256 a = uint8(data[i++]);
            uint256 b = i < len ? uint8(data[i++]) : 0;
            uint256 c = i < len ? uint8(data[i++]) : 0;
            uint256 triple = (a << 16) | (b << 8) | c;
            result[j++] = table[(triple >> 18) & 0x3F];
            result[j++] = table[(triple >> 12) & 0x3F];
            result[j++] = table[(triple >> 6) & 0x3F];
            result[j++] = table[triple & 0x3F];
        }
        uint256 mod = len % 3;
        if (mod == 1) {
            result[encodedLen - 1] = "=";
            result[encodedLen - 2] = "=";
        } else if (mod == 2) {
            result[encodedLen - 1] = "=";
        }
        return string(result);
    }
}
