# Signup

Phone-based authentication API built with Go, PostgreSQL and [Sent DM](https://sent.dm) for OTP delivery.

## Features

- Request, verify and resend phone OTPs.
- Register users after phone verification.
- Authenticate with JWT access tokens.
- Retrieve the authenticated user's profile.
- Track Sent message delivery events through a signed webhook.

## Stack

Go 1.27.5 · PostgreSQL · pgx · Atlas · Zap · JWT · bcrypt · Sent DM

## Requirements

- Go 1.27.5
- PostgreSQL
- [Atlas CLI](https://atlasgo.io/)
- [Air](https://github.com/air-verse/air) for live reload

Docker is used by Atlas for its development database when generating migrations.

## Setup

```sh
git clone https://github.com/nithinK-142/signup.git
cd signup
cp .env.example .env
```

Set the values in `.env`:

| Variable | Description |
| --- | --- |
| `HTTP_ADDR` | HTTP listen address |
| `DATABASE_URL` | PostgreSQL connection URL |
| `OTP_PEPPER` | Secret used to hash OTPs |
| `SENT_API_KEY` | Sent API key |
| `SENT_OTP_TEMPLATE_ID` | Approved Sent OTP template ID |
| `SENT_WEBHOOK_SECRET` | Sent webhook signing secret |
| `JWT_SECRET` | Secret used to sign access tokens |

Create the database named in `DATABASE_URL`, then apply migrations:

```sh
make db-up
```

Start the API:

```sh
make run
```

The server listens on `HTTP_ADDR`. The default is `127.0.0.1:8080`.

## API

All request bodies use JSON.

| Method | Endpoint | Description | Auth |
| --- | --- | --- | --- |
| `GET` | `/health` | Check API and database health | — |
| `POST` | `/api/auth/otp/request` | Send an OTP | — |
| `POST` | `/api/auth/otp/verify` | Verify an OTP | — |
| `POST` | `/api/auth/otp/resend` | Resend an OTP | — |
| `POST` | `/api/auth/register` | Register a verified phone number | — |
| `POST` | `/api/auth/login` | Log in and receive an access token | — |
| `GET` | `/api/user/me` | Get the current user | Bearer token |
| `POST` | `/webhooks/sent` | Receive signed Sent delivery events | Sent signature |

Use the returned `request_id` for OTP verification, resend and registration. Send the access token as `Authorization: Bearer <token>` when calling the profile endpoint.

OTP requests require an E.164 phone number. OTPs expire after five minutes and allow up to five verification attempts. Registration requires a verified phone number.

## Sent webhook

Configure Sent to send message events to:

```text
https://<your-domain>/webhooks/sent
```

Set `SENT_WEBHOOK_SECRET` to the signing secret provided by Sent. The handler verifies the signature and timestamp, then records delivery status and available event metadata for matching messages.

## Development

```sh
make tidy
make run
```

Create and apply a migration:

```sh
make db-diff NAME=<migration-name>
make db-up
```

`make db-diff` uses the GORM models in `internal/models` as the schema source. `make db-up` applies pending files from `migrations/` to `DATABASE_URL`.

Import the `bruno/` directory into [Bruno](https://www.usebruno.com/) to run the API requests. Configure the local environment before sending requests.
