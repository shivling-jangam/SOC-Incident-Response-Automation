# SOC-Incident-Response-Automation

Mini SOC incident management platform. Synthetic data only; response actions are simulated.

Status: Phase 2 (six alert adapters, ingest service and synthetic sample data).

Rule used throughout: a field the alert does not contain stays empty. Nothing is guessed.

Known limit: the audit log blocks UPDATE and DELETE with database triggers, but someone with
direct file access to the database could still drop the table. This is a portfolio project.
