@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Interactive CLI utility intentionally uses colored console status output.
        'PSAvoidUsingWriteHost'
    )
}
