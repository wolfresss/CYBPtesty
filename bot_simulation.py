
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from datetime import datetime

BASE_URL = "https://localhost:7257"
LOGIN_URL = f"{BASE_URL}/Identity/Account/Login"
CANARY_URL = f"{BASE_URL}/canary/canarytesttoken"

session = requests.Session()
session.verify = False

requests.packages.urllib3.disable_warnings()

results = []


def report(name, success, details):
    status = "ZALICZONY" if success else "NIEZALICZONY"

    results.append({
        "name": name,
        "success": success,
        "details": details
    })

    print(f"[{status}] {name}")
    print(f"         {details}")


def simulate_bot():
    print("=" * 60)
    print("SYMULACJA BOTA: CYBP")
    print("=" * 60)
    print("Data:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    print("Cel:", BASE_URL)
    print()

    # TEST 1  pobranie formularza logowania
    print("[1] Pobieranie formularza logowania...")

    try:
        response = session.get(LOGIN_URL, timeout=10)
        soup = BeautifulSoup(response.text, "html.parser")

        if response.status_code != 200:
            report("Dostępność logowania", False,
                   f"HTTP {response.status_code}")
            return

        report("Dostępność logowania", True,
               "Formularz logowania został pobrany.")

        # TEST 2  czy capha 
        captcha_present = (
            soup.find(attrs={"name": "CaptchaAnswer"}) is not None
            and soup.find(attrs={"name": "CaptchaId"}) is not None
        )

        report("CAPTCHA", captcha_present,
               "Wykryto pola CAPTCHA." if captcha_present
               else "Nie znaleziono pól CAPTCHA.")

        # TEST 3  sprawdzenie honeypot
        honeypot = soup.find(attrs={"name": "Website"})

        if honeypot is None:
            report("Honeypot", False,
                   "Nie znaleziono ukrytego pola Website.")
            return

        print()
        print("[2] Symulacja automatycznego wypełnienia formularza...")

        form = honeypot.find_parent("form")

        if form is None:
            report("Honeypot", False,
                   "Nie znaleziono formularza zawierającego honeypot.")
            return

        form_action = form.get("action") or LOGIN_URL
        post_url = urljoin(LOGIN_URL, form_action)

        # Pobranie ukrytych pól, w tym tokenu anty-CSRF.
        data = {}

        for field in form.find_all("input", type="hidden"):
            name = field.get("name")
            if name:
                data[name] = field.get("value", "")

        
        data["Website"] = "automated-bot-test"
        data["Input.Email"] = "bot-test@example.invalid"
        data["Input.Password"] = "test-no-real-account"

        bot_response = session.post(
            post_url,
            data=data,
            timeout=10,
            allow_redirects=True
        )

        honeypot_detected = (
            bot_response.status_code == 200
            and "Nie udało się zalogować" in bot_response.text
        )

        report(
            "Honeypot",
            honeypot_detected,
            "Formularz został obsłużony po wypełnieniu pola-pułapki. "
            "cyy? Honeypot triggered."
        )

    except requests.RequestException as error:
        report("Połączenie z aplikacją", False, str(error))
        return

    # TEST 4  URL Canarytoken
    print()
    print("[3] Test adresu Canarytoken...")

    try:
        response = session.get(CANARY_URL, timeout=10)

        canary_detected = (
            response.status_code == 200
            and "Zarejestrowano zdarzenie" in response.text
        )

        report(
            "Canarytoken URL",
            canary_detected,
            "Aplikacja potwierdziła rejestrację zdarzenia."
            if canary_detected
            else f"Odpowiedź HTTP: {response.status_code}"
        )

    except requests.RequestException as error:
        report("Canarytoken URL", False, str(error))

    # PODSUMOWANIE
    print()
    print("=" * 60)
    print("PODSUMOWANIE SYMULACJI")
    print("=" * 60)

    passed = sum(1 for item in results if item["success"])
    failed = len(results) - passed

    for number, item in enumerate(results, start=1):
        status = "ZALICZONY" if item["success"] else "NIEZALICZONY"
        print(f"{number}. {item['name']}: {status}")

    print("-" * 60)
    print(f"Liczba testów: {len(results)}")
    print(f"Zaliczone:     {passed}")
    print(f"Niezaliczone:  {failed}")
    print("=" * 60)


if __name__ == "__main__":
    simulate_bot()
