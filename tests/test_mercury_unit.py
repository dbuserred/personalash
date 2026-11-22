"""Mercury backend logic that needs no Postgres."""
def test_restore_tolerates_only_settings_unknown_to_an_older_server():
    """A newer pg_restore against an older server reports SET transaction_timeout as an ignored error;
    that is harmless. Any other error still fails the restore."""
    from control_plane.adapters.mercury import restore_succeeded

    newer_client = ('pg_restore: error: could not execute query: ERROR:  unrecognized configuration parameter '
                    '"transaction_timeout"\nCommand was: SET transaction_timeout = 0;\n'
                    'pg_restore: warning: errors ignored on restore: 1\n')
    assert restore_succeeded(1, newer_client)
    real_failure = ('pg_restore: error: could not execute query: ERROR:  permission denied for schema public\n'
                    'pg_restore: warning: errors ignored on restore: 1\n')
    assert not restore_succeeded(1, real_failure)
    assert not restore_succeeded(1, "")
    assert restore_succeeded(0, "")
