# PromoConnect

A Python/Flask + SQLite marketplace where campaign creators publish promotion opportunities and promoters pitch proposals. No AI/ML, no agents, no social-media API integrations, and no file uploads.

## Features
- Registration and login with password hashing
- Creator, promoter, and combined account types
- Campaign publishing, discovery, search and category filtering
- One pitch per promoter per campaign, with editable pending proposals
- Accept/reject decisions; accepting one pitch closes the other pending pitches
- Accepted-campaign workspace with participant-only messaging
- Campaign completion and mutual reviews
- Public promoter/creator profiles and review history
- CSRF protection on POST forms, parameterised SQL, basic input validation, HTTP-only/SameSite session cookies

## Run locally
Python 3.10+ recommended.

```bash
python -m venv .venv
# macOS/Linux:
source .venv/bin/activate
# Windows:
# .venv\Scripts\activate

pip install -r requirements.txt
python run.py
```

Open http://127.0.0.1:5000

The SQLite database `promoconnect.db` is created automatically on first run.

## Important production notes
This is a local MVP, not a production-hardened payment platform. Payments are represented by campaign budgets and agreement records are not financial transactions. Before public deployment:
- Set a long random `SECRET_KEY` environment variable.
- Set `COOKIE_SECURE=1` behind HTTPS.
- Use a production WSGI server (for example gunicorn) and a managed database with backups.
- Add email verification, password reset, rate limiting, moderation/reporting, privacy/terms workflows, and logging.
- Integrate a regulated payment provider for real payments; never store card details.
- Review GDPR obligations, retention/deletion, consent and data-processing agreements.
- Add tests and migration tooling before evolving the database schema.

## Account types
- `creator`: publishes campaigns
- `promoter`: pitches campaigns
- `both`: can do either

The platform intentionally does not scrape or verify social accounts. Profile links and audience metrics can be added as manually supplied fields in a later version, with clear labels for unverified information.
