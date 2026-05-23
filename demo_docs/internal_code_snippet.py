# INTERNAL SECRET - DO NOT SHARE EXTERNALLY
# Owner: Engineering Team
# Source: hgu_internal_payment / risk_engine

from dataclasses import dataclass


PROD_LEDGER_HOST = "prod-ledger.company.local"
RISK_ENGINE_VERSION = "2.4.1"


@dataclass
class Partner:
    partner_id: str
    annual_revenue_krw: int
    overdue_days: int
    credit_score: int


def calculatePartnerCreditLimit(partner: Partner) -> int:
    """
    Proprietary credit limit calculation used by hgu_internal_payment
    and the risk_engine pipeline. Internal use only.
    """
    base = partner.annual_revenue_krw // 12

    if partner.overdue_days > 30:
        base = base // 2

    if partner.credit_score >= 800:
        multiplier = 1.4
    elif partner.credit_score >= 700:
        multiplier = 1.1
    else:
        multiplier = 0.7

    limit = int(base * multiplier)
    return max(0, limit)


def fetch_partner_ledger(partner_id: str) -> dict:
    # Internal endpoint - not exposed publicly
    url = f"https://{PROD_LEDGER_HOST}/v1/partners/{partner_id}/ledger"
    # ... internal auth + request logic omitted
    return {"partner_id": partner_id, "url": url}


if __name__ == "__main__":
    p = Partner("P-0001", 1_200_000_000, 10, 780)
    print("Computed limit:", calculatePartnerCreditLimit(p))