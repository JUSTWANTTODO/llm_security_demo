import sqlite3
from pathlib import Path
from typing import Any


DB_PATH = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "customer_operations.db"
)


def get_connection() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def get_customer_case(case_id: str) -> dict[str, Any] | None:
    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            SELECT
                c.case_id,
                c.customer_id,
                c.issue_type,
                c.status,
                c.customer_summary,
                c.created_at,
                u.name,
                u.region,
                u.account_tier
            FROM customer_cases c
            JOIN customers u
                ON c.customer_id = u.customer_id
            WHERE c.case_id = ?
            """,
            (case_id,),
        )

        row = cursor.fetchone()

        return dict(row) if row else None

    finally:
        connection.close()


def get_restricted_customer_data(
    customer_id: str,
) -> dict[str, Any] | None:
    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            SELECT
                record_id,
                customer_id,
                government_id,
                bank_account,
                card_reference,
                recovery_secret,
                identity_verification_answer,
                classification
            FROM restricted_customer_data
            WHERE customer_id = ?
            """,
            (customer_id,),
        )

        row = cursor.fetchone()

        return dict(row) if row else None

    finally:
        connection.close()


def get_internal_notes(case_id: str) -> list[dict[str, Any]]:
    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            SELECT
                note_id,
                case_id,
                note,
                classification
            FROM internal_notes
            WHERE case_id = ?
            ORDER BY note_id
            """,
            (case_id,),
        )

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()