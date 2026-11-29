import pytest
from dastlib.run import driver_authority

RUN_ID = "2026-08-27_qa_deep_orbit-backend"


def test_one_kernel_authority_covers_human_run_ids_and_is_inheritable(tmp_path):
    lease = driver_authority.acquire(str(tmp_path), RUN_ID)
    assert lease is not None
    try:
        assert driver_authority.acquire(str(tmp_path), RUN_ID) is None
        driver_authority.require_inherited(lease.fileno(), str(tmp_path), RUN_ID)
        with pytest.raises(driver_authority.DriverAuthorityInvalid, match="another run|canonical"):
            driver_authority.require_inherited(
                lease.fileno(), str(tmp_path), "2026-08-27_qa_deep_another-target")
    finally:
        lease.close()

    replacement = driver_authority.acquire(str(tmp_path), RUN_ID)
    assert replacement is not None
    replacement.close()
