# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""Background job runner: every test runs in a thread, reports live progress,
and persists its final result to the database."""
import threading
import time
import traceback
import uuid

SENSITIVE = {"secret", "password", "passwd", "key", "token", "community"}


def redact(params):
    """Never persist or echo credentials (RADIUS secret, test passwords)."""
    return {k: ("******" if k.lower() in SENSITIVE and v else v) for k, v in (params or {}).items()}


class Job:
    def __init__(self, kind, subtype, target, params, agent=None, monitor_id=None):
        self.id = uuid.uuid4().hex[:12]
        self.kind = kind
        self.subtype = subtype
        self.target = target
        self.params = redact(params)
        self.agent = agent
        self.monitor_id = monitor_id
        self.status = "running"
        self.started = time.time()
        self.finished = None
        self.progress = {}
        self.log_lines = []
        self.summary = None
        self.data = None
        self.result_id = None
        self.error = None
        self.cancel = threading.Event()

    def log(self, msg):
        self.log_lines.append("[%s] %s" % (time.strftime("%H:%M:%S"), msg))
        del self.log_lines[:-300]

    def to_dict(self):
        return {
            "id": self.id, "kind": self.kind, "subtype": self.subtype,
            "target": self.target, "status": self.status, "started": self.started,
            "finished": self.finished, "progress": self.progress, "log": self.log_lines,
            "summary": self.summary, "data": self.data, "result_id": self.result_id,
            "error": self.error, "params": self.params, "agent": self.agent,
            "monitor_id": self.monitor_id,
        }


class JobManager:
    def __init__(self, db, on_done=None):
        self.db = db
        self.on_done = on_done  # callback(result_dict) after each result is saved
        self.jobs = {}
        self.lock = threading.Lock()

    def submit(self, kind, subtype, target, fn, params, agent=None, monitor_id=None):
        """fn(job, **params) -> (status, summary, data); status is pass/warn/fail."""
        job = Job(kind, subtype, target, params, agent, monitor_id)
        with self.lock:
            self.jobs[job.id] = job
            # keep memory bounded
            if len(self.jobs) > 200:
                for jid in sorted(self.jobs, key=lambda k: self.jobs[k].started)[:50]:
                    if self.jobs[jid].status != "running":
                        del self.jobs[jid]

        def run():
            try:
                status, summary, data = fn(job, **params)
                job.summary, job.data = summary, data
                job.status = status
            except Exception as e:  # noqa
                job.status = "error"
                job.error = "%s: %s" % (type(e).__name__, e)
                job.log("ERROR " + job.error)
                job.log(traceback.format_exc().splitlines()[-1])
                job.summary = {"error": job.error}
                job.data = {"log": job.log_lines}
            job.finished = time.time()
            data = job.data if isinstance(job.data, dict) else {"result": job.data}
            data["params"] = job.params
            data["log"] = job.log_lines[-100:]
            job.result_id = self.db.save(job.kind, job.subtype, job.target,
                                         "fail" if job.status == "error" else job.status,
                                         job.summary, data, job.finished - job.started,
                                         agent, monitor_id)
            if self.on_done:
                try:
                    self.on_done(self.db.get(job.result_id))
                except Exception as e:  # noqa - never let alerting break the runner
                    job.log("post-processing error: %s" % e)

        threading.Thread(target=run, daemon=True, name="job-" + job.id).start()
        return job

    def get(self, jid):
        return self.jobs.get(jid)

    def active(self):
        return [j.to_dict() for j in self.jobs.values() if j.status == "running"]
