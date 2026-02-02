-- Snort IDS Dashboard Database Initialization
-- PostgreSQL Schema for Alert Storage

-- Create extension for UUID generation
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Alerts table
CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    snort_timestamp VARCHAR(50),
    message TEXT NOT NULL,
    source_ip INET,
    source_port INTEGER,
    destination_ip INET,
    destination_port INTEGER,
    protocol VARCHAR(20),
    sid INTEGER,
    gid INTEGER DEFAULT 1,
    revision INTEGER DEFAULT 1,
    priority INTEGER DEFAULT 3,
    classification VARCHAR(100),
    action VARCHAR(20) DEFAULT 'alert',
    raw_log TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Create indexes for efficient querying
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_destination_ip ON alerts(destination_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_priority ON alerts(priority);
CREATE INDEX IF NOT EXISTS idx_alerts_sid ON alerts(sid);
CREATE INDEX IF NOT EXISTS idx_alerts_classification ON alerts(classification);

-- Alert statistics table (for aggregated data)
CREATE TABLE IF NOT EXISTS alert_statistics (
    id SERIAL PRIMARY KEY,
    period_start TIMESTAMP WITH TIME ZONE NOT NULL,
    period_end TIMESTAMP WITH TIME ZONE NOT NULL,
    total_alerts INTEGER DEFAULT 0,
    critical_count INTEGER DEFAULT 0,
    warning_count INTEGER DEFAULT 0,
    info_count INTEGER DEFAULT 0,
    unique_sources INTEGER DEFAULT 0,
    top_source_ip INET,
    top_classification VARCHAR(100),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_stats_period ON alert_statistics(period_start, period_end);

-- Source IP statistics table
CREATE TABLE IF NOT EXISTS source_statistics (
    id SERIAL PRIMARY KEY,
    source_ip INET NOT NULL,
    alert_count INTEGER DEFAULT 0,
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    classifications TEXT[],
    UNIQUE(source_ip)
);

CREATE INDEX IF NOT EXISTS idx_source_stats_ip ON source_statistics(source_ip);
CREATE INDEX IF NOT EXISTS idx_source_stats_count ON source_statistics(alert_count DESC);

-- Rule statistics table
CREATE TABLE IF NOT EXISTS rule_statistics (
    id SERIAL PRIMARY KEY,
    sid INTEGER NOT NULL,
    gid INTEGER DEFAULT 1,
    hit_count INTEGER DEFAULT 0,
    last_triggered TIMESTAMP WITH TIME ZONE,
    message TEXT,
    UNIQUE(sid, gid)
);

CREATE INDEX IF NOT EXISTS idx_rule_stats_sid ON rule_statistics(sid);
CREATE INDEX IF NOT EXISTS idx_rule_stats_hits ON rule_statistics(hit_count DESC);

-- Function to update source statistics
CREATE OR REPLACE FUNCTION update_source_stats()
RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO source_statistics (source_ip, alert_count, first_seen, last_seen, classifications)
    VALUES (NEW.source_ip, 1, NEW.timestamp, NEW.timestamp, ARRAY[NEW.classification])
    ON CONFLICT (source_ip) DO UPDATE SET
        alert_count = source_statistics.alert_count + 1,
        last_seen = NEW.timestamp,
        classifications = CASE
            WHEN NEW.classification = ANY(source_statistics.classifications)
            THEN source_statistics.classifications
            ELSE array_append(source_statistics.classifications, NEW.classification)
        END;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Function to update rule statistics
CREATE OR REPLACE FUNCTION update_rule_stats()
RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO rule_statistics (sid, gid, hit_count, last_triggered, message)
    VALUES (NEW.sid, NEW.gid, 1, NEW.timestamp, NEW.message)
    ON CONFLICT (sid, gid) DO UPDATE SET
        hit_count = rule_statistics.hit_count + 1,
        last_triggered = NEW.timestamp;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Create triggers
DROP TRIGGER IF EXISTS trigger_update_source_stats ON alerts;
CREATE TRIGGER trigger_update_source_stats
    AFTER INSERT ON alerts
    FOR EACH ROW
    EXECUTE FUNCTION update_source_stats();

DROP TRIGGER IF EXISTS trigger_update_rule_stats ON alerts;
CREATE TRIGGER trigger_update_rule_stats
    AFTER INSERT ON alerts
    FOR EACH ROW
    EXECUTE FUNCTION update_rule_stats();

-- View for recent alerts with all details
CREATE OR REPLACE VIEW recent_alerts AS
SELECT
    a.id,
    a.timestamp,
    a.snort_timestamp,
    a.message,
    a.source_ip,
    a.source_port,
    a.destination_ip,
    a.destination_port,
    a.protocol,
    a.sid,
    a.priority,
    a.classification,
    CASE
        WHEN a.priority = 1 THEN 'critical'
        WHEN a.priority = 2 THEN 'warning'
        ELSE 'info'
    END AS severity
FROM alerts a
ORDER BY a.timestamp DESC
LIMIT 1000;

-- View for alert summary by category
CREATE OR REPLACE VIEW alert_summary AS
SELECT
    classification,
    COUNT(*) as alert_count,
    COUNT(DISTINCT source_ip) as unique_sources,
    MIN(timestamp) as first_occurrence,
    MAX(timestamp) as last_occurrence
FROM alerts
WHERE timestamp > NOW() - INTERVAL '24 hours'
GROUP BY classification
ORDER BY alert_count DESC;

-- View for top attackers
CREATE OR REPLACE VIEW top_attackers AS
SELECT
    source_ip,
    alert_count,
    first_seen,
    last_seen,
    array_length(classifications, 1) as attack_types
FROM source_statistics
ORDER BY alert_count DESC
LIMIT 20;

-- Sample query functions
-- Get alerts by time range
CREATE OR REPLACE FUNCTION get_alerts_by_time(
    start_time TIMESTAMP WITH TIME ZONE,
    end_time TIMESTAMP WITH TIME ZONE
)
RETURNS TABLE (
    id UUID,
    timestamp TIMESTAMP WITH TIME ZONE,
    message TEXT,
    source_ip INET,
    destination_ip INET,
    priority INTEGER,
    classification VARCHAR
) AS $$
BEGIN
    RETURN QUERY
    SELECT a.id, a.timestamp, a.message, a.source_ip, a.destination_ip, a.priority, a.classification
    FROM alerts a
    WHERE a.timestamp BETWEEN start_time AND end_time
    ORDER BY a.timestamp DESC;
END;
$$ LANGUAGE plpgsql;

-- Get alert count by hour
CREATE OR REPLACE FUNCTION get_hourly_alert_count(hours INTEGER DEFAULT 24)
RETURNS TABLE (
    hour TIMESTAMP WITH TIME ZONE,
    alert_count BIGINT
) AS $$
BEGIN
    RETURN QUERY
    SELECT
        date_trunc('hour', timestamp) as hour,
        COUNT(*) as alert_count
    FROM alerts
    WHERE timestamp > NOW() - (hours || ' hours')::INTERVAL
    GROUP BY date_trunc('hour', timestamp)
    ORDER BY hour;
END;
$$ LANGUAGE plpgsql;

-- Insert some initial test data (optional)
-- Uncomment to populate with sample data
/*
INSERT INTO alerts (snort_timestamp, message, source_ip, source_port, destination_ip, destination_port, protocol, sid, priority, classification)
VALUES
    ('01/26-12:00:00.000000', 'TCP SYN Port Scan Detected', '172.20.0.100', 45678, '172.20.0.20', 80, 'TCP', 1000030, 2, 'network-scan'),
    ('01/26-12:00:01.000000', 'ICMP Echo Request (Ping)', '172.20.0.100', 0, '172.20.0.20', 0, 'ICMP', 1000001, 3, 'icmp-event'),
    ('01/26-12:00:02.000000', 'SSH Brute Force Attack', '172.20.0.100', 54321, '172.20.0.30', 22, 'TCP', 1000021, 1, 'attempted-admin');
*/

-- Grant permissions
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO snort;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO snort;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO snort;

-- Confirmation message
DO $$
BEGIN
    RAISE NOTICE 'Snort IDS Dashboard database initialized successfully!';
END $$;
