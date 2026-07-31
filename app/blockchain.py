from web3 import Web3
import json
import os
from .config import Config

class BlockchainHelper:
    def __init__(self):
        self.w3 = Web3(Web3.HTTPProvider(Config.GANACHE_URL))
        self.contract_address = Config.CONTRACT_ADDRESS
        self.contract = None
        self._load_contract()

    def _load_contract(self):
        if not self.contract_address:
            print("Warning: CONTRACT_ADDRESS is not set in .env")
            return
            
        contract_path = os.path.join(os.getcwd(), 'build', 'contracts', 'Forensic.json')
        if not os.path.exists(contract_path):
            print(f"Warning: Contract artifact not found at {contract_path}. Please run 'truffle compile'.")
            return
            
        with open(contract_path, 'r') as f:
            contract_json = json.load(f)
            contract_abi = contract_json['abi']
            
        # Check if connected
        if not self.w3.is_connected():
            print(f"Warning: Failed to connect to Web3 provider at {Config.GANACHE_URL}")
            return
            
        self.contract = self.w3.eth.contract(address=self.contract_address, abi=contract_abi)

    def is_connected(self):
        return self.w3.is_connected() and self.contract is not None

    def add_report(self, fileid, lid, date, description, refid, status, filename):
        if not self.is_connected():
            return False, "Not connected to blockchain"
            
        try:
            # Use the first account in Ganache as the default sender for simplicity in this demo
            default_account = self.w3.eth.accounts[0]
            
            tx_hash = self.contract.functions.addReport(
                str(fileid),
                str(lid),
                str(date),
                str(description),
                str(refid),
                str(status),
                str(filename)
            ).transact({'from': default_account})
            
            # Wait for transaction to be mined
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
            return True, receipt.transactionHash.hex()
        except Exception as e:
            return False, str(e)

    def get_all_reports(self):
        if not self.is_connected():
            return []
            
        try:
            count = self.contract.functions.getReportCount().call()
            reports = []
            for i in range(count):
                report = self.contract.functions.getReport(i).call()
                # report is a tuple: (fileid, lid, date, description, refid, status, filename, timestamp)
                reports.append({
                    'fileid': report[0],
                    'lid': report[1],
                    'date': report[2],
                    'description': report[3],
                    'refid': report[4],
                    'status': report[5],
                    'filename': report[6],
                    'timestamp': report[7]
                })
            # Return reversed so newest is first
            return reports[::-1]
        except Exception as e:
            print(f"Error fetching blockchain reports: {e}")
            return []
