from pathlib import Path


def test_start_bat_bootstraps_environment_and_runs_streamlit() -> None:
    script = Path("start.bat")

    assert script.exists()

    content = script.read_text(encoding="utf-8").lower()
    assert "python -m venv .venv" in content
    assert ".venv\\scripts\\python.exe" in content
    assert "-m pip install" in content
    assert "-e ." in content
    assert "-m streamlit run app.py" in content


def test_startup_generated_paths_are_gitignored() -> None:
    content = Path(".gitignore").read_text(encoding="utf-8").lower()

    assert ".venv/" in content
    assert "__pycache__/" in content
    assert "*.egg-info/" in content
