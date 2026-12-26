safeupdate: qualifying UPDATE and DELETE
=============================

This is a DLL-only administrative guard against accidental UPDATE or DELETE without WHERE. It is not a permission boundary. There is no CREATE EXTENSION command; use LOAD 'safeupdate' or configure shared_preload_libraries following UPSTREAM-README.md.
