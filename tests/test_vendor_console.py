"""PR 19 vendor control plane: the two pages, the lab buttons' new home, and the vendor's sign-in landing."""
from support import Api, CITY


def test_vendor_console_and_hospital_console_are_served(world):
    vendor = world.client.get("/vendor")
    assert vendor.status_code == 200
    assert b"Vendor control plane" in vendor.data

    hospital = world.client.get("/")
    assert hospital.status_code == 200
    assert b"Cybrot SOC Core" in hospital.data


def test_lab_buttons_live_only_in_the_vendor_console(world):
    hospital = world.client.get("/").get_data(as_text=True)
    assert "/api/demo" not in hospital
    assert "/api/autolabel" not in hospital
    assert "/api/reset" not in hospital

    vendor = world.client.get("/vendor").get_data(as_text=True)
    assert "/api/demo" in vendor and "/api/autolabel" in vendor and "/api/reset" in vendor


def test_vendor_admin_is_sent_to_the_vendor_console_after_sign_in(world):
    hospital = world.client.get("/").get_data(as_text=True)
    assert 'location.replace("/vendor")' in hospital


def test_vendor_console_never_reads_hospital_analysts_or_unscoped_hospital_data(world):
    vendor = world.client.get("/vendor").get_data(as_text=True)
    assert "/api/analysts" not in vendor
    assert "/api/executive-summary" not in vendor


def test_me_reports_the_lab_flag_only_to_the_vendor_admin(world):
    vendor = Api(world, "platform", "vendor_admin").get("/api/me").get_json()
    assert vendor["role"] == "vendor_admin"
    assert isinstance(vendor["lab_endpoints"], bool)

    hospital = Api(world, CITY, "hospital_admin").get("/api/me").get_json()
    assert "lab_endpoints" not in hospital
