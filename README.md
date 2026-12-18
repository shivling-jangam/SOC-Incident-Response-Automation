# SOC-Incident-Response-Automation

Mini SOC incident management platform. Synthetic data only; response actions are simulated.

Status: Phase 1 (data model, database and append-only audit log).

Known limit: the audit log blocks UPDATE and DELETE with database triggers, but someone with
direct file access to the database could still drop the table. This is a portfolio project.
