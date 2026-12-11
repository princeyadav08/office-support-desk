# Office Support Desk (My College Project)

A small web portal where visitors send an inquiry and an admin manages those inquiries from a dashboard. This was my first full web project, built while learning Python and Flask.

## Features

- Public inquiry form with an email confirmation to the visitor
- Admin login (email or phone + password)
- Password reset with a one-time password (OTP) sent by email
- Admin dashboard: view, edit, delete inquiries, mark them Pending / Resolved
- Export all inquiries as a CSV file

## Tech stack

- Python, Flask, Gunicorn
- SQLite (single file database)
- HTML, CSS, JavaScript (Jinja templates)
- Gmail SMTP for sending emails

## Run it locally

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env             # then fill in your own values
```

Load the variables from `.env` into your shell (or set them by hand), then:

```bash
python app.py
```

Open http://127.0.0.1:5000. The first admin account is created from `ADMIN_EMAIL` and `ADMIN_PASSWORD` the first time the app starts.

## Configuration

All secrets come from environment variables. Nothing secret is stored in the code. See `.env.example` for the full list:

| Variable | Purpose |
|----------|---------|
| `SECRET_KEY` | Signs login sessions (use a long random value) |
| `SMTP_EMAIL` / `SMTP_APP_PASSWORD` | Gmail account and App Password used to send emails |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` / `ADMIN_PHONE` | First admin account |
| `DB_PATH` | Optional, location of the SQLite file |

## Deploy (Render)

1. Create a Web Service from this repository. The `Procfile` starts the app with Gunicorn.
2. Add the environment variables above in the service's Environment settings.

Note: on Render's free plan the disk is temporary, so the SQLite database is reset when the service restarts or redeploys. This is a limitation of this small project.

## Known limitations

- SQLite on temporary storage (see above); a real deployment would use PostgreSQL.
- No automated tests are included in this repository.
- Inquiries and admin accounts share one table.

## What I learned

Building this showed me why secrets must stay out of Git, why passwords must be hashed, and why a project needs a README and a `.gitignore`. My next project, OpsDesk, applies those lessons from day one.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first.

## License

Released under the [MIT License](LICENSE).
