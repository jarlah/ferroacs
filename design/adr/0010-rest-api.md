# ADR-0010: REST/JSON API replaces the SOAP web service

Status: accepted

`/api/v1` JSON over HTTP, auth by bearer token (a personal API token, or the expiring one that
`POST /api/v1/login/token` returns for a password, or with OIDC an IdP access token, ADR-0018)
or the UI session cookie. HTTP Basic was
accepted until beta and then removed: it sends the password with every request. DTOs live in
`ferroacs-model::api` and are shared by the server, the CLI and the Leptos UI (server
functions call the same `ferroacs-storage` service layer). An API change that breaks the UI or
CLI fails to compile.
