
_test_number = 0


def pytest_runtest_logreport(report):
    global _test_number

    if report.when != "call":
        return

    _test_number += 1

    status = {
        "passed": "ZALICZONY",
        "failed": "NIEZALICZONY",
        "skipped": "POMINIĘTY"
    }.get(report.outcome, "NIEZNANY")

    print(
        f"\nTest nr {_test_number}: {report.nodeid} | "
        f"Wynik: {status} | "
        f"Czas wykonania: {report.duration * 1000:.2f} ms"
    )
