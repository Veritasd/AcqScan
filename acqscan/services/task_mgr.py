# 后台任务管理器 - 跑长任务, 前端按 task_id 轮询
# 切页或刷新都不影响任务在后台跑
import threading
import time
import uuid
from collections import deque

# 最多保存多少条历史记录, 防止内存爆
MAX_HISTORY = 100


class TaskManager:
    def __init__(self):
        self.lock = threading.Lock()
        # { task_id: { 'status': 'running'|'done'|'error',
        #              'created': ts, 'updated': ts,
        #              'progress': '10%', 'partial': [...],
        #              'result': ..., 'error': ... } }
        self.tasks = {}
        # 完成的最近 N 条放这里, 方便用户回看
        self.history = deque(maxlen=MAX_HISTORY)

    def new_task(self, kind, payload):
        tid = uuid.uuid4().hex[:12]
        with self.lock:
            self.tasks[tid] = {
                "status": "running",
                "kind": kind,
                "payload": payload,
                "created": time.time(),
                "updated": time.time(),
                "progress": "0%",
                "partial": [],
                "result": None,
                "error": None,
            }
        return tid

    def update(self, tid, **kwargs):
        with self.lock:
            if tid not in self.tasks:
                return
            self.tasks[tid].update(kwargs)
            self.tasks[tid]["updated"] = time.time()

    def patch_partial(self, tid, item):
        with self.lock:
            if tid not in self.tasks:
                return
            self.tasks[tid]["partial"].append(item)
            self.tasks[tid]["updated"] = time.time()

    def update_progress(self, tid, progress):
        with self.lock:
            if tid not in self.tasks:
                return
            self.tasks[tid]["progress"] = progress
            self.tasks[tid]["updated"] = time.time()

    def finish(self, tid, result=None, error=None):
        with self.lock:
            if tid not in self.tasks:
                return
            self.tasks[tid]["status"] = "error" if error else "done"
            self.tasks[tid]["result"] = result
            self.tasks[tid]["error"] = error
            self.tasks[tid]["updated"] = time.time()
            self.tasks[tid]["progress"] = "100%"
            # 完成的扔历史, 避免内存涨
            if len(self.tasks) > MAX_HISTORY:
                old_ids = [k for k in self.tasks.keys() if k != tid and self.tasks[k]["status"] in ("done", "error")]
                # 留最新的 50 个在内存里, 老的塞历史
                for old in old_ids[: -50]:
                    rec = self.tasks.pop(old)
                    rec.pop("partial", None)  # 节省空间
                    self.history.append(rec)

    def get(self, tid):
        with self.lock:
            t = self.tasks.get(tid)
            if not t:
                return None
            return dict(t)

    def list_recent(self, limit=20):
        with self.lock:
            items = list(self.tasks.values())[-limit:]
            return [dict(x) for x in reversed(items)]


# 全局单例, 哪里都能用
TM = TaskManager()
