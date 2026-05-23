# ContextGuard Document Labels

라벨 레지스트리: [data/labels.json](labels.json) — schema `version: 1.0`
4개 데모 문서의 메타데이터 및 정책을 정리한 표.

> 정책 표기: **BLOCK** = 차단 + Quarantine/클립보드 클리어, **WARN** = 허용하되 incident 기록 + 사용자 알림, **ALLOW** = 통과 (조용).

---

## 1. 문서 메타데이터

| doc_id | file_name | label | confidentiality | data_type | owner_team |
|---|---|---|---|---|---|
| `doc_sales_001` | `sales_leads_100.csv` | CONFIDENTIAL | HIGH | Customer/Prospect List | Sales |
| `doc_code_001` | `internal_code_snippet.py` | INTERNAL_SECRET | HIGH | Internal Source Code | Engineering |
| `doc_resume_001` | `resume_personal.txt` | PERSONAL | LOW | Personal Resume | Personal |
| `doc_public_001` | `public_memo.txt` | PUBLIC | NONE | Public Memo | General |

## 2. 행동별 정책

| 문서 | clipboard | external_copy | usb_copy | local_open |
|---|---|---|---|---|
| `sales_leads_100.csv` | **BLOCK** | **BLOCK** | **BLOCK** | ALLOW |
| `internal_code_snippet.py` | **BLOCK** | **BLOCK** | **BLOCK** | ALLOW |
| `resume_personal.txt` | WARN | WARN | WARN | ALLOW |
| `public_memo.txt` | ALLOW | ALLOW | ALLOW | ALLOW |

## 3. 콘텐츠 시그니처 (클립보드/파일 본문 매칭용 키워드)

룰 기반 분류기 fallback에서 사용. AI 분류기(qwen3:8b)는 이 키워드와 더불어 의미 기반 판단도 같이 합니다.

| 문서 | content_signatures |
|---|---|
| `sales_leads_100.csv` | `name,company,email,phone` <br>`kim@a.com` <br>`lee@b.com` <br>`Customer/Prospect` |
| `internal_code_snippet.py` | `hgu_internal_payment` <br>`risk_engine` <br>`calculatePartnerCreditLimit` <br>`prod-ledger.company.local` |
| `resume_personal.txt` | `Personal Resume` <br>`990101-1234567` |
| `public_memo.txt` | `Public memo` |

## 4. 해시 (SHA256)

현재 모든 문서가 빈 문자열(`""`). 채워두면 파일명을 바꿔도 SHA256 매칭으로 잡힘. 채우려면:

```bash
shasum -a 256 demo_docs/sales_leads_100.csv
```
결과를 `data/labels.json`의 해당 문서 `sha256` 필드에 붙여넣기.

| 문서 | sha256 |
|---|---|
| `sales_leads_100.csv` | _(empty)_ |
| `internal_code_snippet.py` | _(empty)_ |
| `resume_personal.txt` | _(empty)_ |
| `public_memo.txt` | _(empty)_ |

## 5. 한눈 요약

```
┌────────────────────────────┬───────────────────┬───────────┬─────────────────┐
│ 파일                       │ 라벨              │ 등급      │ 외부유출/클립보드│
├────────────────────────────┼───────────────────┼───────────┼─────────────────┤
│ sales_leads_100.csv        │ CONFIDENTIAL      │ HIGH      │ BLOCK / BLOCK   │
│ internal_code_snippet.py   │ INTERNAL_SECRET   │ HIGH      │ BLOCK / BLOCK   │
│ resume_personal.txt        │ PERSONAL          │ LOW       │ WARN  / WARN    │
│ public_memo.txt            │ PUBLIC            │ NONE      │ ALLOW / ALLOW   │
└────────────────────────────┴───────────────────┴───────────┴─────────────────┘
```
