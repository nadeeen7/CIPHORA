# Forensic Security

A blockchain-based forensic evidence management system built with Flask, MySQL, and Ethereum (Ganache).

## Prerequisites
- **Python 3.10+**
- **Node.js** and **npm**
- **MySQL Server**
- **Ganache** (GUI or CLI)

## Installation & Setup

1. **Clone/Navigate to project directory**
   ```bash
   cd forensic
   ```

2. **Install Python Dependencies**
   ```bash
   python -m venv venv
   # Activate venv: `venv\Scripts\activate` on Windows, `source venv/bin/activate` on Linux/Mac
   pip install -r requirements.txt
   ```

3. **Install Node Dependencies & Truffle**
   ```bash
   npm install
   ```

4. **Setup Database**
   - Start your MySQL server.
   - Run the provided `schema.sql` script to create the `forensic_db` database and all required tables. It will also insert a default admin user.
   ```bash
   mysql -u root -p < schema.sql
   ```

5. **Setup Blockchain (Ganache)**
   - Start Ganache. Ensure it is running on `127.0.0.1:7545`.
   - Compile and deploy the smart contract using Truffle:
   ```bash
   npx truffle compile
   npx truffle migrate
   ```
   - Copy the deployed **contract address** from the migration output.

6. **Configure Environment**
   - Open the `.env` file in the project root.
   - Update `DB_PASSWORD` if necessary.
   - Paste the copied contract address into `CONTRACT_ADDRESS`.

## Running the Application
```bash
python run.py
```
Open `http://127.0.0.1:5000` in your browser.

## Default Login
You can log in as admin using the seed data from `schema.sql`.
- **Username:** `admin`
- **Password:** `admin`

## User Flows
- **Admin**: Oversees system, views Blockchain Audit Trail.
- **Police**: Registers crimes, requests forensic reports from Hospitals.
- **Hospital**: Receives requests, allocates them to Labs, receives completed reports, allocates to Doctors.
- **Lab**: Uploads reports (records hash to Blockchain).
- **Doctor**: Reviews and verifies reports (records verification to Blockchain).
