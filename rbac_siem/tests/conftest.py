"""Pytest anchor for the ``rbac_siem`` package.

Because this file sits inside a package, pytest's default import mode puts the
directory *containing* ``rbac_siem/`` on ``sys.path`` when loading it. That lets
``pytest rbac_siem`` import the package without ``python -m`` or ``PYTHONPATH``.
"""
