pg_jobmon: autonomous logging
=============================

Requires the host PostgreSQL dblink extension. No DLL or preload is in this ZIP. Install only in PostgreSQL instances and schemas you administer. Do not reuse the disposable smoke test authentication settings in production. Review access to the mapping table and jobmon functions before use by non-admin roles. See UPSTREAM-README.md. Fresh installation and autonomous rollback are tested; upgrading prior versions is not part of this run.
