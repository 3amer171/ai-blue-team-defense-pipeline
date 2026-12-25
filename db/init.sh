#!/bin/sh
# Runs once, when the database is first created.
set -e
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v dpw="$DETECTOR_DB_PASSWORD" <<'E'
CREATE TABLE events(
  id bigserial PRIMARY KEY, event_id text UNIQUE NOT NULL, timestamp_utc timestamptz NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
  source text NOT NULL, event_type text NOT NULL, src_ip text, dst_ip text, host_id text, "user" text, process text, mitre_hint text,
  raw_log text NOT NULL, extra jsonb NOT NULL DEFAULT '{}', exercise_run_id text, attack_stage text);
CREATE INDEX ON events(timestamp_utc); CREATE INDEX ON events(src_ip);
-- No-cheating rule (DEP-02): the detector may only read this view, which does not contain the exercise tags.
CREATE VIEW ml_events AS SELECT id,event_id,timestamp_utc,received_at,source,event_type,src_ip,dst_ip,host_id,"user",process,mitre_hint,raw_log,extra FROM events;
CREATE TABLE dead_letters(id bigserial PRIMARY KEY, at timestamptz DEFAULT now(), source text, raw text, error text);
CREATE TABLE assets(asset_id text PRIMARY KEY, hostname text, ip_or_url text, criticality_tier int, mtd_minutes int, rpo_minutes int,
  applicable_standards jsonb, owner text, kind text, refreshed_at timestamptz DEFAULT now());
CREATE TABLE incidents(
  incident_id text PRIMARY KEY, title text, created_at timestamptz DEFAULT now(), updated_at timestamptz DEFAULT now(),
  first_event_at timestamptz, detected_at timestamptz, contained_at timestamptz, resolved_at timestamptz,
  target_asset text, criticality_tier int, severity text, strength text, src_ips jsonb DEFAULT '[]', users jsonb DEFAULT '[]', hosts jsonb DEFAULT '[]',
  techniques jsonb DEFAULT '[]', status text DEFAULT 'open', residual_status text DEFAULT 'open', version int DEFAULT 1, soar_version int DEFAULT 0,
  brief jsonb, brief_version int DEFAULT 0, exported_version int DEFAULT 0, finding_id text, archived boolean DEFAULT false);
CREATE TABLE detections(id bigserial PRIMARY KEY, incident_id text REFERENCES incidents, technique text, title text, detected_at timestamptz DEFAULT now(),
  strength text, confidence real, votes jsonb, explanation jsonb, evidence_ids jsonb);
CREATE TABLE actions(id bigserial PRIMARY KEY, incident_id text, action text, target text, status text, tier int, reasons jsonb, blast jsonb, results jsonb,
  requested_at timestamptz DEFAULT now(), decided_by text, decided_at timestamptz, executed_at timestamptz, expires_at timestamptz, retest jsonb,
  UNIQUE(incident_id, action, target));
CREATE TABLE findings(finding_id text PRIMARY KEY, received_at timestamptz DEFAULT now(), exercise_run_id text, target_asset text, body jsonb, retest jsonb, incident_id text);
CREATE TABLE llm_usage(id bigserial PRIMARY KEY, at timestamptz DEFAULT now(), module text, model text, prompt_tokens int, output_tokens int, seconds real, ok boolean, note text);
CREATE TABLE audit(id bigserial PRIMARY KEY, at timestamptz DEFAULT now(), actor text, action text, detail text, prev_hash text, hash text);
CREATE FUNCTION no_change() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit log is append-only'; END $$;
CREATE TRIGGER audit_locked BEFORE UPDATE OR DELETE OR TRUNCATE ON audit FOR EACH STATEMENT EXECUTE FUNCTION no_change();
CREATE TABLE state(key text PRIMARY KEY, value jsonb);
CREATE ROLE detector LOGIN PASSWORD :'dpw';
GRANT SELECT ON ml_events, assets TO detector;
GRANT SELECT, INSERT, UPDATE ON incidents, detections, state TO detector;
GRANT SELECT, INSERT ON audit TO detector;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO detector;
E
