DO $$
DECLARE
    event_count bigint;
    operation_count bigint;
    committed_count bigint;
    conflict_count bigint;
    head_sequence bigint;
BEGIN
    SELECT count(*) INTO event_count
      FROM revocation.events
     WHERE scope_id = 'repo:concurrency';

    SELECT count(*),
           count(*) FILTER (WHERE status = 'committed'),
           count(*) FILTER (WHERE status = 'conflict')
      INTO operation_count, committed_count, conflict_count
      FROM revocation.operations
     WHERE scope_id = 'repo:concurrency';

    SELECT sequence INTO head_sequence
      FROM revocation.scope_heads
     WHERE scope_id = 'repo:concurrency';

    IF event_count <> 1 OR operation_count <> 2
       OR committed_count <> 1 OR conflict_count <> 1
       OR head_sequence <> 1
    THEN
        RAISE EXCEPTION
            'concurrent compare-and-append invariant failed: events %, operations %, committed %, conflicts %, head %',
            event_count, operation_count, committed_count, conflict_count, head_sequence;
    END IF;
END;
$$;
