-- Modify "otp_deliveries" table
ALTER TABLE "otp_deliveries" ADD COLUMN "failed_at" timestamptz NULL;
-- Create "otp_delivery_events" table
CREATE TABLE "otp_delivery_events" (
  "otp_delivery_events_id" uuid NOT NULL DEFAULT gen_random_uuid(),
  "otp_deliveries_id" uuid NOT NULL,
  "event_id" text NOT NULL,
  "event" text NOT NULL,
  "channel" text NULL,
  "delivery_status" text NOT NULL,
  "failure_code" text NULL,
  "failure_reason" text NULL,
  "occurred_at" timestamptz NOT NULL,
  "received_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("otp_delivery_events_id"),
  CONSTRAINT "fk_otp_deliveries_events" FOREIGN KEY ("otp_deliveries_id") REFERENCES "otp_deliveries" ("otp_deliveries_id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "chk_otp_delivery_events_status" CHECK (delivery_status = ANY (ARRAY['pending'::text, 'sent'::text, 'delivered'::text, 'failed'::text]))
);
-- Create index "idx_otp_delivery_events_delivery_occurred" to table: "otp_delivery_events"
CREATE INDEX "idx_otp_delivery_events_delivery_occurred" ON "otp_delivery_events" ("otp_deliveries_id", "occurred_at" DESC);
-- Create index "idx_otp_delivery_events_event_id" to table: "otp_delivery_events"
CREATE UNIQUE INDEX "idx_otp_delivery_events_event_id" ON "otp_delivery_events" ("event_id");
