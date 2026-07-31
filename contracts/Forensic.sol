// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

contract Forensic {
    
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

    // Mapping from report ID (fileid) to ReportData array (to keep history/audit trail if needed, or just update)
    // Actually, simpler to just store a list of all transactions for audit.
    ReportData[] public reportLedger;

    event ReportAdded(string fileid, string lid, string date, string description, string refid, string status, string filename);

    function addReport(
        string memory _fileid,
        string memory _lid,
        string memory _date,
        string memory _description,
        string memory _refid,
        string memory _status,
        string memory _filename
    ) public {
        ReportData memory newReport = ReportData({
            fileid: _fileid,
            lid: _lid,
            date: _date,
            description: _description,
            refid: _refid,
            status: _status,
            filename: _filename,
            timestamp: block.timestamp
        });
        
        reportLedger.push(newReport);
        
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
