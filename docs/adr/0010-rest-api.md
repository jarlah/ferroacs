# ADR-0010: REST/JSON API replaces the SOAP web service

Status: accepted

`/api/v1` JSON over HTTP, auth by bearer API token or basic. DTOs live in
`ferroacs-model::api` and are shared by the server, the CLI and the Leptos UI (server
functions call the same `ferroacs-storage` service layer). An API change that breaks the UI or
CLI fails to compile.
