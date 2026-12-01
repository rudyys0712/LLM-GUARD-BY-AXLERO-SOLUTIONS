# LLM-Guard Red Team Module

## Purpose
Automated security testing for the LLM-Guard prompt firewall.

## Responsibilities
- Jailbreak test dataset
- Prompt injection testing
- Firewall API integration
- Automated security testing
- Block rate measurement
- False positive and false negative analysis
- JSON test reports

## Folder Structure

- attacks.json: Test dataset
- dataset.py: Dataset loading and validation
- test_dataset.py: Dataset tests
- metrics.py: Security metrics
- test_metrics.py: Metrics tests
- firewall_client.py: Firewall API client
- simulator.py: Automated simulator
- test_simulator.py: Simulator tests

## Installation

pip install pytest

## Run Tests

python -m pytest red_team -v

## Run Simulator

python -m red_team.simulator

## Firewall API

The API endpoint and response format must be
confirmed with the backend team.