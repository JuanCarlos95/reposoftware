CREATE TABLE IF NOT EXISTS sync_events (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    store_id UUID NOT NULL,
    device_id UUID NOT NULL,
    device_sequence BIGINT NOT NULL,
    event_type TEXT NOT NULL,
    schema_version SMALLINT NOT NULL,
    aggregate_type TEXT NOT NULL,
    aggregate_id UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, device_sequence)
);

CREATE INDEX IF NOT EXISTS idx_sync_events_tenant_received
ON sync_events(tenant_id, received_at);
