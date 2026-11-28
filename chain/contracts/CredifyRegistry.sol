// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title CredifyRegistry
/// @notice Anchors SHA-256 document fingerprints with the registrant's address and a timestamp.
/// @dev Anchoring proves INTEGRITY and REGISTRATION TIME only. It does not prove that a document
///      is genuine, nor that the registrant is a trusted issuer. Registration is first-come:
///      whoever anchors a hash first owns that record, and a hash can never be anchored twice.
contract CredifyRegistry {
    struct Record {
        address owner;
        uint64 anchoredAt;
        bool revoked;
    }

    mapping(bytes32 => Record) private records;

    event Anchored(bytes32 indexed docHash, address indexed owner, string cid, uint64 anchoredAt);
    event Revoked(bytes32 indexed docHash, address indexed owner);

    error EmptyHash();
    error EmptyCid();
    error AlreadyAnchored(bytes32 docHash);
    error NotAnchored(bytes32 docHash);
    error NotOwner(bytes32 docHash, address caller);
    error AlreadyRevoked(bytes32 docHash);

    /// @notice Register a document hash together with its IPFS CID.
    function anchor(bytes32 docHash, string calldata cid) external {
        if (docHash == bytes32(0)) revert EmptyHash();
        if (bytes(cid).length == 0) revert EmptyCid();
        if (records[docHash].owner != address(0)) revert AlreadyAnchored(docHash);

        uint64 ts = uint64(block.timestamp);
        records[docHash] = Record({owner: msg.sender, anchoredAt: ts, revoked: false});
        emit Anchored(docHash, msg.sender, cid, ts);
    }

    /// @notice Mark your own record as revoked. The record and its timestamp remain on chain forever.
    function revoke(bytes32 docHash) external {
        Record storage r = records[docHash];
        if (r.owner == address(0)) revert NotAnchored(docHash);
        if (r.owner != msg.sender) revert NotOwner(docHash, msg.sender);
        if (r.revoked) revert AlreadyRevoked(docHash);

        r.revoked = true;
        emit Revoked(docHash, msg.sender);
    }

    /// @notice Look up a record. An unknown hash returns (address(0), 0, false).
    function verify(bytes32 docHash) external view returns (address owner, uint64 anchoredAt, bool revoked) {
        Record storage r = records[docHash];
        return (r.owner, r.anchoredAt, r.revoked);
    }
}
