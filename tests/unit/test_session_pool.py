import threading

from dastlib.session_pool import ExecutionKind, SessionPool


def test_backup_and_owned_operation_do_not_spend_a_model_slot():
    release = threading.Event()
    entered = [threading.Event() for _ in range(2)]

    def work(index):
        entered[index].set()
        assert release.wait(3)

    with SessionPool(1) as pool:
        try:
            for index, kind in enumerate((ExecutionKind.MODEL, ExecutionKind.OPERATION)):
                assert pool.submit(job_id=kind, attempt=1, execution_kind=kind,
                                   function=lambda i=index: work(i))
            assert all(event.wait(1) for event in entered)
            # A host experiment runs beside a model session without consuming one of its slots.
            assert pool.active == 2 and pool.model_active == 1
            assert not pool.submit(job_id="second-model", attempt=1, function=lambda: None)
            assert not pool.submit(job_id="second-operation", attempt=1,
                                   execution_kind=ExecutionKind.OPERATION, function=lambda: None)
            assert pool.wait(timeout=0.01) == ()
        finally:
            release.set()


def test_independent_sessions_overlap_up_to_capacity():
    started = [threading.Event(), threading.Event()]
    release = threading.Event()

    def work(index):
        started[index].set()
        assert release.wait(2)
        return index

    with SessionPool(2) as pool:
        assert pool.submit(job_id="one", attempt=1, function=lambda: work(0))
        assert pool.submit(job_id="two", attempt=1, function=lambda: work(1))
        assert started[0].wait(2) and started[1].wait(2)
        assert pool.active == 2
        release.set()
        completed = []
        while pool.active:
            completed.extend(pool.wait())

    assert {row.value for row in completed} == {0, 1}


def test_concurrency_key_is_exclusive_and_released_after_success_or_error():
    started = threading.Event()
    release = threading.Event()

    def held():
        started.set()
        assert release.wait(2)
        return "done"

    with SessionPool(2) as pool:
        assert pool.submit(job_id="one", attempt=1, concurrency_key="asset:a", function=held)
        assert started.wait(2)
        assert not pool.submit(
            job_id="two", attempt=1, concurrency_key="asset:a", function=lambda: "wrong",
        )
        assert pool.submit(
            job_id="other", attempt=1, concurrency_key="asset:b", function=lambda: "other",
        )
        release.set()
        while pool.active:
            pool.wait()

        assert pool.submit(
            job_id="error", attempt=2, concurrency_key="asset:a",
            function=lambda: (_ for _ in ()).throw(RuntimeError("boom")),
        )
        failed = pool.wait()
        assert len(failed) == 1 and isinstance(failed[0].error, RuntimeError)
        assert pool.submit(
            job_id="retry", attempt=3, concurrency_key="asset:a", function=lambda: "reused",
        )
        assert pool.wait()[0].value == "reused"
