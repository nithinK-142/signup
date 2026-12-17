-- Create "otp" table
CREATE TABLE "otp" (
  "otp_id" uuid NOT NULL DEFAULT gen_random_uuid(),
  "request_id" text NOT NULL,
  "phone_number" character varying(32) NOT NULL,
  "otp_hash" bytea NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "attempts" bigint NOT NULL DEFAULT 0,
  "status" text NOT NULL DEFAULT 'pending',
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("otp_id"),
  CONSTRAINT "chk_otp_attempts" CHECK (attempts >= 0),
  CONSTRAINT "chk_otp_status" CHECK (status = ANY (ARRAY['pending'::text, 'verified'::text, 'failed'::text]))
);
-- Create index "idx_otp_request_id" to table: "otp"
CREATE UNIQUE INDEX "idx_otp_request_id" ON "otp" ("request_id");
-- Create index "otp_phone_created_at_idx" to table: "otp"
CREATE INDEX "otp_phone_created_at_idx" ON "otp" ("phone_number", "created_at" DESC);
-- Create "users" table
CREATE TABLE "users" (
  "user_id" uuid NOT NULL DEFAULT gen_random_uuid(),
  "phone_number" character varying(32) NOT NULL,
  "email" character varying(255) NULL,
  "name" character varying(255) NOT NULL,
  "password_hash" text NULL,
  "phone_verified" boolean NOT NULL DEFAULT false,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("user_id")
);
-- Create index "idx_users_phone_number" to table: "users"
CREATE UNIQUE INDEX "idx_users_phone_number" ON "users" ("phone_number");
-- Create "otp_deliveries" table
CREATE TABLE "otp_deliveries" (
  "otp_deliveries_id" uuid NOT NULL DEFAULT gen_random_uuid(),
  "otp_id" uuid NOT NULL,
  "sent_message_id" text NULL,
  "delivery_status" text NOT NULL DEFAULT 'pending',
  "delivered_at" timestamptz NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("otp_deliveries_id"),
  CONSTRAINT "fk_otp_otp_deliveries" FOREIGN KEY ("otp_id") REFERENCES "otp" ("otp_id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "chk_otp_delivery_status" CHECK (delivery_status = ANY (ARRAY['pending'::text, 'sent'::text, 'delivered'::text, 'failed'::text]))
);
-- Create index "idx_otp_deliveries_sent_message_id" to table: "otp_deliveries"
CREATE UNIQUE INDEX "idx_otp_deliveries_sent_message_id" ON "otp_deliveries" ("sent_message_id");
-- Create index "otp_deliveries_otp_created_idx" to table: "otp_deliveries"
CREATE INDEX "otp_deliveries_otp_created_idx" ON "otp_deliveries" ("otp_id", "created_at" DESC);
