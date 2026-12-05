# DetectionFoundry shortcuts. Run inside a virtualenv with requirements.txt installed.
PY ?= python

.PHONY: test validate convert convert-check coverage coverage-check pytest wazuh-test wazuh-bundle intel misp

test: validate convert-check coverage-check pytest

validate:
	$(PY) -m foundry validate

convert:
	$(PY) -m foundry convert

convert-check:
	$(PY) -m foundry convert --check

coverage:
	$(PY) -m foundry coverage

coverage-check:
	$(PY) -m foundry coverage --check

pytest:
	$(PY) -m pytest -q

wazuh-test:
	$(PY) -m foundry wazuh-test

wazuh-bundle:
	$(PY) -m foundry wazuh-bundle build/wazuh

intel:
	$(PY) -m intel.gap_report

misp:
	$(PY) -m intel.misp_export
