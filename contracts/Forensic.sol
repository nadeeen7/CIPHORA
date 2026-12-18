// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

/**
 * @title CIPHORA Forensic Evidence Integrity Smart Contract
 * @notice Anchors SHA-256 evidence hashes and provides immutable on-chain verification
 *         for digital forensic artifacts and chain of custody tracking.
 * @dev Every Trace Matters. Implements authorized registrar access control, direct O(1)
 *      hash lookup, duplicate protection with conflict detection, and backward-compatible APIs.
 */
contract Forensic {
    
    // Contract Owner (Administrator)
    address public owner;

    // Authorized Registrars (Forensic Labs, Law Enforcement, Medical Examiners)
    mapping(address => bool) public authorizedRegistrars;

    // Direct Evidence Record Struct
    struct EvidenceRecord {
        string fileid;
        string sha256Hash;
        string caseRef;
        string filename;
        address registrar;
        uint256 blockNumber;
        uint256 timestamp;
        bool exists;
    }

    // Direct O(1) Mapping: fileid => EvidenceRecord
    mapping(string => EvidenceRecord) private evidenceRecords;

    // Legacy Report Data Struct (Preserved for backward compatibility)
    struct ReportData {
        string fileid;
        string lid;
        string date;
        string description;
        string refid; // case/FIR reference
        string status;
        string filename;
        uint256 timestamp;
    }

    // Legacy Ledger Array (Preserved for backward compatibility)
    ReportData[] public reportLedger;

    // Events
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event RegistrarUpdated(address indexed registrar, bool authorized, address indexed authorizer);
    event EvidenceAnchored(
        string indexed fileid,
        string sha256Hash,
        string caseRef,
        string filename,
        address indexed registrar,
        uint256 blockNumber,
        uint256 timestamp
    );
    event ReportAdded(
        string fileid,
        string lid,
        string date,
        string description,
        string refid,
        string status,
        string filename
    );

    // Modifiers
    modifier onlyOwner() {
        require(msg.sender == owner, "Caller is not the contract owner");
        _;
    }

    modifier onlyAuthorized() {
        require(
            msg.sender == owner || authorizedRegistrars[msg.sender],
            "Caller is not authorized to anchor forensic evidence"
        );
        _;
    }

    /**
     * @notice Initializes the contract setting deployer as the initial owner and registrar.
     */
    constructor() {
        owner = msg.sender;
        authorizedRegistrars[msg.sender] = true;
        emit OwnershipTransferred(address(0), msg.sender);
        emit RegistrarUpdated(msg.sender, true, msg.sender);
    }

    /**
     * @notice Transfers ownership of the contract to a new address.
     * @param _newOwner Address of the new contract owner.
     */
    function transferOwnership(address _newOwner) external onlyOwner {
        require(_newOwner != address(0), "New owner cannot be zero address");
        address prevOwner = owner;
        owner = _newOwner;
        emit OwnershipTransferred(prevOwner, _newOwner);
    }

    /**
     * @notice Authorizes or revokes a forensic registrar address.
     * @param _registrar Address of the registrar.
     * @param _authorized Authorization status (true = active, false = revoked).
     */
    function setRegistrar(address _registrar, bool _authorized) external onlyOwner {
        require(_registrar != address(0), "Registrar cannot be zero address");
        authorizedRegistrars[_registrar] = _authorized;
        emit RegistrarUpdated(_registrar, _authorized, msg.sender);
    }

    /**
     * @notice Validates that a string is a valid 64-character hexadecimal SHA-256 string.
     */
    function isValidSHA256(string memory _hash) public pure returns (bool) {
        bytes memory b = bytes(_hash);
        if (b.length != 64) {
            return false;
        }
        for (uint256 i = 0; i < 64; i++) {
            bytes1 char = b[i];
            if (
                !(char >= 0x30 && char <= 0x39) && // 0-9
                !(char >= 0x61 && char <= 0x66) && // a-f
                !(char >= 0x41 && char <= 0x46)    // A-F
            ) {
                return false;
            }
        }
        return true;
    }

    /**
     * @notice Core Phase 3 Function: Anchors evidence SHA-256 hash on-chain with conflict protection.
     * @dev If fileid is already registered with identical hash, succeeds idempotently.
     *      If fileid is already registered with a conflicting hash, transaction reverts.
     * @param _fileid Unique evidence report identifier.
     * @param _sha256Hash The 64-character SHA-256 hash of the evidence file.
     * @param _caseRef Case / FIR reference number.
     * @param _filename Stored evidence filename.
     */
    function anchorEvidence(
        string memory _fileid,
        string memory _sha256Hash,
        string memory _caseRef,
        string memory _filename
    ) public onlyAuthorized returns (bool) {
        require(bytes(_fileid).length > 0, "Evidence ID cannot be empty");
        require(isValidSHA256(_sha256Hash), "Invalid SHA-256 hash: must be 64 hexadecimal characters");

        // Conflict & Idempotency Check
        if (evidenceRecords[_fileid].exists) {
            EvidenceRecord storage existing = evidenceRecords[_fileid];
            require(
                keccak256(bytes(existing.sha256Hash)) == keccak256(bytes(_sha256Hash)),
                "Conflicting hash for existing evidence ID: tampering detected or ID reuse"
            );
            // Idempotent: Hash already anchored identically
            return true;
        }

        // Store new EvidenceRecord
        evidenceRecords[_fileid] = EvidenceRecord({
            fileid: _fileid,
            sha256Hash: _sha256Hash,
            caseRef: _caseRef,
            filename: _filename,
            registrar: msg.sender,
            blockNumber: block.number,
            timestamp: block.timestamp,
            exists: true
        });

        // Maintain legacy ledger array for backward compatibility
        reportLedger.push(ReportData({
            fileid: _fileid,
            lid: _caseRef,
            date: "",
            description: _sha256Hash,
            refid: _caseRef,
            status: "anchored",
            filename: _filename,
            timestamp: block.timestamp
        }));

        emit EvidenceAnchored(
            _fileid,
            _sha256Hash,
            _caseRef,
            _filename,
            msg.sender,
            block.number,
            block.timestamp
        );

        emit ReportAdded(_fileid, _caseRef, "", _sha256Hash, _caseRef, "anchored", _filename);
        return true;
    }

    /**
     * @notice On-Chain Direct Verification: Compares supplied hash with registered hash.
     * @param _fileid Evidence identifier.
     * @param _sha256Hash SHA-256 hash to verify against the on-chain record.
     * @return exists True if evidence ID has been anchored.
     * @return matched True if supplied hash matches registered hash identically.
     * @return registeredHash The immutable on-chain registered SHA-256 hash.
     * @return blockNumber The block number in which the record was anchored.
     * @return timestamp The on-chain block timestamp of anchoring.
     */
    function verifyEvidenceHash(
        string memory _fileid,
        string memory _sha256Hash
    ) external view returns (
        bool exists,
        bool matched,
        string memory registeredHash,
        uint256 blockNumber,
        uint256 timestamp
    ) {
        if (!evidenceRecords[_fileid].exists) {
            return (false, false, "", 0, 0);
        }

        EvidenceRecord storage r = evidenceRecords[_fileid];
        bool isMatch = (keccak256(bytes(r.sha256Hash)) == keccak256(bytes(_sha256Hash)));
        return (true, isMatch, r.sha256Hash, r.blockNumber, r.timestamp);
    }

    /**
     * @notice Direct O(1) Lookup: Retrieves an anchored evidence record by ID.
     */
    function getEvidenceRecord(
        string memory _fileid
    ) external view returns (
        string memory fileid,
        string memory sha256Hash,
        string memory caseRef,
        string memory filename,
        address registrar,
        uint256 blockNumber,
        uint256 timestamp,
        bool exists
    ) {
        EvidenceRecord storage r = evidenceRecords[_fileid];
        return (
            r.fileid,
            r.sha256Hash,
            r.caseRef,
            r.filename,
            r.registrar,
            r.blockNumber,
            r.timestamp,
            r.exists
        );
    }

    // =========================================================================
    // Legacy API Functions (Preserved for 100% Backward Compatibility)
    // =========================================================================

    /**
     * @notice Legacy addReport endpoint, protected by onlyAuthorized and input validation.
     * @dev Maps _description as the SHA-256 hash if it is a valid 64-char hash.
     */
    function addReport(
        string memory _fileid,
        string memory _lid,
        string memory _date,
        string memory _description,
        string memory _refid,
        string memory _status,
        string memory _filename
    ) public onlyAuthorized {
        require(bytes(_fileid).length > 0, "Evidence ID cannot be empty");

        // If _description is a 64-char SHA256 hash, index it in evidenceRecords
        if (isValidSHA256(_description)) {
            if (evidenceRecords[_fileid].exists) {
                EvidenceRecord storage existing = evidenceRecords[_fileid];
                require(
                    keccak256(bytes(existing.sha256Hash)) == keccak256(bytes(_description)),
                    "Conflicting hash for existing evidence ID"
                );
            } else {
                evidenceRecords[_fileid] = EvidenceRecord({
                    fileid: _fileid,
                    sha256Hash: _description,
                    caseRef: _refid,
                    filename: _filename,
                    registrar: msg.sender,
                    blockNumber: block.number,
                    timestamp: block.timestamp,
                    exists: true
                });
                emit EvidenceAnchored(
                    _fileid,
                    _description,
                    _refid,
                    _filename,
                    msg.sender,
                    block.number,
                    block.timestamp
                );
            }
        }

        reportLedger.push(ReportData({
            fileid: _fileid,
            lid: _lid,
            date: _date,
            description: _description,
            refid: _refid,
            status: _status,
            filename: _filename,
            timestamp: block.timestamp
        }));

        emit ReportAdded(_fileid, _lid, _date, _description, _refid, _status, _filename);
    }

    function getReportCount() public view returns (uint256) {
        return reportLedger.length;
    }

    function getReport(uint256 _index) public view returns (
        string memory fileid,
        string memory lid,
        string memory date,
        string memory description,
        string memory refid,
        string memory status,
        string memory filename,
        uint256 timestamp
    ) {
        require(_index < reportLedger.length, "Index out of bounds");
        ReportData storage r = reportLedger[_index];
        return (r.fileid, r.lid, r.date, r.description, r.refid, r.status, r.filename, r.timestamp);
    }
}
