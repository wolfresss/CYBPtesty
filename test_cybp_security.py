import copy
import json
import re
import unittest
from pathlib import Path

import requests
from bs4 import BeautifulSoup


BASE_URL = "https://localhost:7257"
LOGIN_URL = f"{BASE_URL}/Identity/Account/Login"


requests.packages.urllib3.disable_warnings(
    requests.packages.urllib3.exceptions.InsecureRequestWarning
)


class CYBPSecurityTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.session = requests.Session()
        cls.session.verify = False
        cls.session.headers.update({
            "User-Agent": "CYBP-Python-Security-Tests/1.0"
        })

    @classmethod
    def tearDownClass(cls):
        cls.session.close()

    def get_login_page(self):
        return self.session.get(LOGIN_URL, timeout=10)

    @staticmethod
    def get_log_path():
       
        # CYBP.Pytests/test_cybp_security.py
        return (
            Path(__file__).resolve().parent.parent
            / "CYBP"
            / "App_Data"
            / "security-log.json"
        )

    def load_security_logs(self):
        log_path = self.get_log_path()
        self.assertTrue(
            log_path.exists(),
            f"Nie znaleziono pliku dziennika: {log_path}"
        )

        with log_path.open("r", encoding="utf-8-sig") as file:
            logs = json.load(file)

        self.assertIsInstance(logs, list)
        return logs

    def assert_route_requires_authentication(self, path):
        # Każde s odrębna sesja.
        with requests.Session() as session:
            session.verify = False
            response = session.get(
                f"{BASE_URL}{path}",
                timeout=10,
                allow_redirects=False
            )

        self.assertIn(
            response.status_code,
            [302, 401, 403],
            f"{path}: oczekiwano przekierowania lub odmowy dostępu, "
            f"otrzymano HTTP {response.status_code}"
        )

    
    def test_01_home_page_available(self):
        response = self.session.get(f"{BASE_URL}/", timeout=10)
        self.assertEqual(response.status_code, 200)
        print("Strona główna jest dostępna.")

    
    def test_02_login_page_available(self):
        response = self.get_login_page()
        self.assertEqual(response.status_code, 200)
        print("Strona logowania jest dostępna.")

    
    def test_03_captcha_present(self):
        response = self.get_login_page()
        self.assertEqual(response.status_code, 200)
        self.assertIn("CaptchaAnswer", response.text)
        self.assertIn("CaptchaId", response.text)
        print("Pola własnej CAPTCHA są obecne w formularzu.")

    
    def test_04_honeypot_present(self):
        response = self.get_login_page()
        self.assertEqual(response.status_code, 200)
        self.assertIn('name="Website"', response.text)
        print("Ukryte pole honeypot jest obecne.")

    
    def test_05_canary_url(self):
        response = self.session.get(
            f"{BASE_URL}/canary/canarytesttoken",
            timeout=10
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Zarejestrowano zdarzenie", response.text)
        print("Canarytoken URL zarejestrował zdarzenie.")

    
    def test_06_invalid_canary_token(self):
        response = self.session.get(
            f"{BASE_URL}/canary/nieprawidlowytoken",
            timeout=10
        )
        self.assertEqual(response.status_code, 404)
        print("Nieprawidłowy token Canary został odrzucony.")

    
    def test_07_login_page_contains_form(self):
        response = self.get_login_page()
        self.assertEqual(response.status_code, 200)

        soup = BeautifulSoup(response.text, "html.parser")
        self.assertIsNotNone(soup.find("form"))
        print("Formularz logowania został wygenerowany.")

    
    def test_08_login_page_uses_https(self):
        response = self.get_login_page()
        self.assertEqual(response.url.split(":", 1)[0].lower(), "https")
        print("Strona logowania korzysta z HTTPS.")

    
    def test_09_admin_panel_requires_authentication(self):
        self.assert_route_requires_authentication("/Admin")
        print("Panel administratora wymaga uwierzytelnienia.")

    
    def test_10_admin_index_requires_authentication(self):
        self.assert_route_requires_authentication("/Admin/Index")
        print("Widok zarządzania użytkownikami wymaga uwierzytelnienia.")

    
    def test_11_security_logs_require_authentication(self):
        self.assert_route_requires_authentication("/SecurityLogs")
        print("Dziennik bezpieczeństwa wymaga uwierzytelnienia.")

    
    def test_12_security_logs_export_requires_authentication(self):
        self.assert_route_requires_authentication("/SecurityLogs/Export")
        print("Eksport dziennika wymaga uwierzytelnienia.")

    
    def test_13_change_password_requires_authentication(self):
        self.assert_route_requires_authentication(
            "/Identity/Account/Manage/ChangePassword"
        )
        print("Zmiana hasła wymaga uwierzytelnienia.")

    
    def test_14_manage_account_requires_authentication(self):
        self.assert_route_requires_authentication(
            "/Identity/Account/Manage"
        )
        print("Panel zarządzania kontem wymaga uwierzytelnienia.")

    
    def test_15_canary_events_require_authentication(self):
        self.assert_route_requires_authentication("/Admin/CanaryEvents")
        print("Podgląd zdarzeń Canary wymaga uwierzytelnienia.")

    
    def test_16_security_logs_filter_requires_authentication(self):
        self.assert_route_requires_authentication("/SecurityLogs/Filter")
        print("Filtrowanie dziennika wymaga uwierzytelnienia.")

    
    def test_17_security_log_file_exists(self):
        log_path = self.get_log_path()
        self.assertTrue(
            log_path.exists(),
            f"Nie znaleziono pliku: {log_path}"
        )
        print("Plik dziennika bezpieczeństwa istnieje.")

    
    def test_18_security_log_valid_json(self):
        logs = self.load_security_logs()
        self.assertIsInstance(logs, list)
        print("Dziennik zawiera poprawny format JSON.")

    
    def test_19_security_log_required_fields(self):
        logs = self.load_security_logs()
        self.assertGreater(len(logs), 0, "Dziennik jest pusty.")

        required_fields = [
            "Id",
            "User",
            "TimestampUtc",
            "Action",
            "Description",
            "Result",
            "Hash"
        ]

        for index, entry in enumerate(logs, start=1):
            self.assertIsInstance(entry, dict)
            for field in required_fields:
                self.assertIn(
                    field,
                    entry,
                    f"Brak pola {field} we wpisie nr {index}."
                )

        print("Wpisy zawierają wymagane pola.")

   
    def test_20_security_log_hash_format(self):
        logs = self.load_security_logs()
        self.assertGreater(len(logs), 0, "Dziennik jest pusty.")

        for entry in logs:
            self.assertRegex(
                entry["Hash"],
                r"^[A-Fa-f0-9]{64}$",
                f"Nieprawidłowy format Hash we wpisie {entry.get('Id')}."
            )

        print("Wartości Hash mają format 64 znaków szesnastkowych.")

   
    def test_21_security_log_previous_hash_chain(self):
        logs = self.load_security_logs()
        self.assertGreater(len(logs), 0, "Dziennik jest pusty.")

        expected_previous_hash = None

        for index, entry in enumerate(logs, start=1):
            self.assertEqual(
                entry.get("PreviousHash"),
                expected_previous_hash,
                f"Naruszenie łańcucha PreviousHash przy wpisie nr {index}."
            )
            expected_previous_hash = entry["Hash"]

        print("Łańcuch PreviousHash jest spójny.")

    
    def test_22_security_log_sha3_hash_length(self):
        logs = self.load_security_logs()
        self.assertGreater(len(logs), 0, "Dziennik jest pusty.")

        for entry in logs:
            value = entry.get("Hash", "")
            self.assertEqual(len(value), 64)
            self.assertRegex(value, r"^[A-Fa-f0-9]+$")

        
        print("Długość skrótów jest zgodna z SHA3-256 (256 bitów).")

   
    def test_23_security_log_description_is_string(self):
        logs = self.load_security_logs()
        self.assertGreater(len(logs), 0, "Dziennik jest pusty.")

        for entry in logs:
            self.assertIsInstance(entry.get("Description"), str)

        print("Pole Description ma typ tekstowy.")

    
    def test_24_security_log_user_is_present(self):
        logs = self.load_security_logs()
        self.assertGreater(len(logs), 0, "Dziennik jest pusty.")

        for entry in logs:
            self.assertIsInstance(entry.get("User"), str)
            self.assertTrue(entry["User"].strip())

        print("Wpisy zawierają identyfikację użytkownika.")

   
    def test_25_security_log_previous_hash_format(self):
        logs = self.load_security_logs()
        self.assertGreater(len(logs), 0, "Dziennik jest pusty.")

        for entry in logs:
            previous_hash = entry.get("PreviousHash")
            if previous_hash is not None:
                self.assertRegex(
                    previous_hash,
                    r"^[A-Fa-f0-9]{64}$"
                )

        print("Wartości PreviousHash mają poprawny format.")

   
    def test_26_removing_entry_breaks_chain_in_copy(self):
        logs = self.load_security_logs()
        self.assertGreaterEqual(
            len(logs),
            3,
            "Do testu usunięcia wpisu potrzebne są co najmniej 3 rekordy."
        )

        modified_logs = copy.deepcopy(logs)
        del modified_logs[1]

        # Sprawdzenie wyłącznie kopii w pamięc
      
        chain_is_valid = True
        expected_previous_hash = None

        for entry in modified_logs:
            if entry.get("PreviousHash") != expected_previous_hash:
                chain_is_valid = False
                break
            expected_previous_hash = entry.get("Hash")

        self.assertFalse(
            chain_is_valid,
            "Po usunięciu środkowego wpisu łańcuch nadal wygląda na spójny."
        )
        print("Usunięcie środkowego wpisu z kopii narusza łańcuch.")

    
    def test_27_login_form_has_antiforgery_token(self):
        response = self.get_login_page()
        self.assertEqual(response.status_code, 200)

        soup = BeautifulSoup(response.text, "html.parser")
        token = soup.find(
            "input",
            {"name": "__RequestVerificationToken"}
        )

        self.assertIsNotNone(
            token,
            "Formularz logowania nie zawiera tokenu anty-CSRF."
        )
        print("Formularz logowania zawiera token anty-CSRF.")

   
    def test_28_login_form_has_required_fields(self):
        response = self.get_login_page()
        self.assertEqual(response.status_code, 200)

        soup = BeautifulSoup(response.text, "html.parser")

        self.assertIsNotNone(
            soup.find("input", {"name": "Input.Email"}),
            "Brak pola Input.Email."
        )
        self.assertIsNotNone(
            soup.find("input", {"name": "Input.Password"}),
            "Brak pola Input.Password."
        )
        print("Formularz zawiera pola e-mail i hasła.")

   
    def test_29_login_form_has_captcha_challenge_fields(self):
        response = self.get_login_page()
        self.assertEqual(response.status_code, 200)

        soup = BeautifulSoup(response.text, "html.parser")

        self.assertIsNotNone(
            soup.find("input", {"name": "CaptchaAnswer"}),
            "Brak pola CaptchaAnswer."
        )
        self.assertIsNotNone(
            soup.find("input", {"name": "CaptchaId"}),
            "Brak pola CaptchaId."
        )
        print("Formularz zawiera pola identyfikujące wyzwanie CAPTCHA.")


if __name__ == "__main__":
    unittest.main(verbosity=2)
