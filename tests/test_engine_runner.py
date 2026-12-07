from nox.engine.runner import Command, DryRunRunner, SubprocessRunner, make_runner


def test_command_quotes_spaces():
    command = Command(["echo", "hello world"])
    assert command.text == "echo 'hello world'"


def test_command_requires_arguments():
    try:
        Command([])
    except ValueError as error:
        assert "argument" in str(error)
    else:  # pragma: no cover
        raise AssertionError("empty command should fail")


def test_dry_run_runner_records_without_executing():
    runner = DryRunRunner()
    result = runner.run(Command(["this-binary-does-not-exist"]))
    assert result.ok is True
    assert result.dry_run is True
    assert [command.argv[0] for command in runner.commands] == ["this-binary-does-not-exist"]
    runner.reset()
    assert runner.commands == []


def test_subprocess_runner_reports_missing_binary():
    result = SubprocessRunner().run(Command(["nox-definitely-missing-binary"]))
    assert result.returncode == 127
    assert "not found" in result.stderr


def test_subprocess_runner_runs_a_real_command():
    result = SubprocessRunner(max_runtime=10).run(Command(["echo", "nox"], timeout=5))
    assert result.ok is True
    assert "nox" in result.stdout
    assert result.dry_run is False


def test_make_runner_selects_implementation():
    assert isinstance(make_runner(True), DryRunRunner)
    assert isinstance(make_runner(False), SubprocessRunner)


def test_runtime_budget_is_enforced():
    runner = SubprocessRunner(max_runtime=0)
    result = runner.run(Command(["echo", "late"]))
    assert result.returncode == 124
