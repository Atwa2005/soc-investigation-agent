# Query Library

Reusable, read-only query patterns live in `dashboards/queries/`. They are KQL-style examples, not drop-in rules: map table and field names to the tenant's schema, add a bounded time range and tenant filter, and validate results against baseline activity before using them for decisions. A query result is a lead, not proof of compromise.
