# GCP Security Audit Tool

A multi-project security auditing tool for Google Cloud that evaluates configurations across multiple services and generates structured audit reports.

---

## Overview

This tool performs automated security checks across GCP projects and identifies misconfigurations related to IAM, networking, compute, storage, and other services.

---

## Features

- Multi-project scanning
- Parallel execution for faster audits
- Coverage across multiple GCP services:
  - IAM
  - Compute Engine
  - VPC
  - Cloud Storage
  - GKE
  - Cloud Run
  - Load Balancers
  - Secret Manager
  - Logging & Monitoring
  - BigQuery, Pub/Sub, DNS, Scheduler, Tasks

- Detection of:
  - Public IAM access
  - Privileged role assignments
  - Public VM exposure
  - Public Cloud Run services

- Generates structured Excel audit reports

---

## Architecture

1. Authenticate using service account
2. Fetch active GCP projects
3. Run parallel scans across services
4. Aggregate findings
5. Generate Excel audit report

---

## Tech Stack

- Python
- Google Cloud SDK (python clients)
- OpenPyXL

---

## Usage

```bash
python gcp_audit.py