# pguint Windows patch notice

The source release is pguint 1.20260630, commit 409259655a66ab51a4de76164ff27607b306361a. The SQL extension remains uint, default version 0.

This package contains a local generator change for exact signed/unsigned order and equality, including B-tree support comparators. Negative signed values are handled before evaluation of an otherwise safe unsigned comparison. SQL definitions, casts, arithmetic and package ABI are unchanged. The equivalent SQL control default uses single quotes around 0 to satisfy packaging validation without a runtime change. See patches/signed-unsigned-order.patch in the pgextwin build repository; this change is not an upstream release.

Original pguint copyright terms are in LICENSE. The source identifies its int1 input helper as derived from the former PostgreSQL pg_atoi. PostgreSQL copyright and permission terms are retained separately in LICENSES/POSTGRESQL-COPYRIGHT. No PostgreSQL server, CRT or third-party runtime is redistributed in this ZIP.
