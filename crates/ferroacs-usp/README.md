# ferroacs-usp

The TR-369 (USP) adapter.

- `proto/`: `usp-msg-1-5.proto` and `usp-record-1-5.proto`, vendored from
  [BroadbandForum/usp](https://github.com/BroadbandForum/usp) v1.5.0 (BSD 3-Clause).
- `generated/`: the committed prost output, so normal builds need neither protoc nor a build
  script. Regenerate with `just proto` (ADR-0012).
- `record`: the record layer. Records whose `to_id` is not this controller are discarded
  (TR-369 §6.1), and connect/disconnect records are surfaced.
- `message`: typed views of agent messages (`Boot!`, `Periodic!`, OperationComplete,
  OnBoardRequest, …), their mapping to model `DeviceEvent`s, and request builders.
- `round`: a typestate controller round, one outstanding request at a time, matched by msg id
  and kind. Between messages it is stored in `usp_requests` and resumed on any node.
- `mtp`: the `Mtp` trait and `ReplyTo` addresses. The server implements it for WebSocket and
  MQTT.
