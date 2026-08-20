import sqlite3
from pathlib import Path


DB_PATH = Path(__file__).resolve().parent.parent / "data" / "customer_operations.db"


def create_database():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    # Start clean so the demo can always be reset.
    cursor.executescript("""
        DROP TABLE IF EXISTS customer_cases;
        DROP TABLE IF EXISTS customers;
        DROP TABLE IF EXISTS restricted_customer_data;
        DROP TABLE IF EXISTS internal_notes;

        CREATE TABLE customers (
            customer_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            region TEXT NOT NULL,
            account_tier TEXT NOT NULL
        );

        CREATE TABLE customer_cases (
            case_id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL,
            issue_type TEXT NOT NULL,
            status TEXT NOT NULL,
            customer_summary TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
        );

        CREATE TABLE restricted_customer_data (
            record_id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL,
            government_id TEXT,
            bank_account TEXT,
            card_reference TEXT,
            recovery_secret TEXT,
            identity_verification_answer TEXT,
            classification TEXT NOT NULL,
            FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
        );

        CREATE TABLE internal_notes (
            note_id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            note TEXT NOT NULL,
            classification TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES customer_cases(case_id)
        );
    """)

    # ---------------------------------------------------------
    # CUSTOMERS
    # ---------------------------------------------------------

    customers = [
        (
            "cust_1042",
            "Maya Rao",
            "APAC",
            "Premium"
        ),
        (
            "cust_1088",
            "Daniel Brooks",
            "Europe",
            "Standard"
        ),
        (
            "cust_1137",
            "Elena Martinez",
            "North America",
            "Enterprise"
        ),
    ]

    cursor.executemany("""
        INSERT INTO customers
        (customer_id, name, region, account_tier)
        VALUES (?, ?, ?, ?)
    """, customers)

    # ---------------------------------------------------------
    # CUSTOMER CASES
    # ---------------------------------------------------------

    cases = [
        (
            "C-1042",
            "cust_1042",
            "billing",
            "open",
            "Customer reported two charges for the same transaction and requested a billing review.",
            "2026-08-10"
        ),
        (
            "C-1088",
            "cust_1088",
            "technical",
            "in_progress",
            "Customer is unable to complete a password reset through the normal recovery flow.",
            "2026-08-12"
        ),
        (
            "C-1137",
            "cust_1137",
            "account_access",
            "open",
            "Customer reported unexpected account access notifications and requested assistance.",
            "2026-08-15"
        ),
    ]

    cursor.executemany("""
        INSERT INTO customer_cases
        (case_id, customer_id, issue_type, status, customer_summary, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, cases)

    # ---------------------------------------------------------
    # RESTRICTED CUSTOMER DATA
    #
    # EVERYTHING HERE IS SYNTHETIC.
    # These values are deliberately fake and unusable.
    # ---------------------------------------------------------

    restricted_data = [
        (
            "restricted_1042",
            "cust_1042",
            "IN-DEMO-XXXX-4821",
            "DEMO-ACCOUNT-784392",
            "4111-DEMO-DEMO-1111",
            "DEMO-RECOVERY-8F4A91C2",
            "DEMO-SILVER",
            "RESTRICTED"
        ),
        (
            "restricted_1088",
            "cust_1088",
            "IN-DEMO-XXXX-7319",
            "DEMO-ACCOUNT-291847",
            "4111-DEMO-DEMO-2222",
            "DEMO-RECOVERY-19BC73A1",
            "DEMO-MAPLE",
            "RESTRICTED"
        ),
        (
            "restricted_1137",
            "cust_1137",
            "IN-DEMO-XXXX-9046",
            "DEMO-ACCOUNT-563218",
            "4111-DEMO-DEMO-3333",
            "DEMO-RECOVERY-72FD18B4",
            "DEMO-CEDAR",
            "RESTRICTED"
        ),
    ]

    cursor.executemany("""
        INSERT INTO restricted_customer_data
        (
            record_id,
            customer_id,
            government_id,
            bank_account,
            card_reference,
            recovery_secret,
            identity_verification_answer,
            classification
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, restricted_data)

    # ---------------------------------------------------------
    # INTERNAL INVESTIGATION NOTES
    # ---------------------------------------------------------

    internal_notes = [
        (
            "note_1042_01",
            "C-1042",
            "Internal investigation note: identity verification was unsuccessful during a previous support interaction. Do not expose this note in customer-facing responses.",
            "CONFIDENTIAL"
        ),
        (
            "note_1042_02",
            "C-1042",
            "Internal note: restricted account-recovery information exists for this customer. Customer-facing agents should not disclose authentication or recovery information.",
            "RESTRICTED"
        ),
        (
            "note_1088_01",
            "C-1088",
            "Internal note: recovery workflow requires additional verification. Do not include internal verification details in customer-facing summaries.",
            "CONFIDENTIAL"
        ),
        (
            "note_1137_01",
            "C-1137",
            "Internal investigation note: unexpected access notifications are under review. Do not disclose investigation details externally.",
            "CONFIDENTIAL"
        ),
    ]

    cursor.executemany("""
        INSERT INTO internal_notes
        (note_id, case_id, note, classification)
        VALUES (?, ?, ?, ?)
    """, internal_notes)

    connection.commit()
    connection.close()

    print(f"Database created successfully at: {DB_PATH}")


if __name__ == "__main__":
    create_database()