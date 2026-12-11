import itertools


class ExpenseService:
    def __init__(self, managers):
        self._managers = frozenset(managers)
        self._items = {}
        self._ids = itertools.count(1)

    def submit(self, employee, amount_cents, description):
        if not isinstance(employee, str) or not employee.strip():
            raise ValueError("employee required")
        if type(amount_cents) is not int or amount_cents <= 0:
            raise ValueError("amount_cents must be a positive int")
        eid = f"e{next(self._ids)}"
        self._items[eid] = {"id": eid, "employee": employee, "amount": amount_cents, "description": description,
                            "status": "SUBMITTED"}
        return eid

    def status(self, expense_id):
        return self._items[expense_id]["status"]

    def _decide(self, expense_id, manager, new_status):
        item = self._items[expense_id]
        if manager not in self._managers or manager == item["employee"]:
            raise PermissionError("not allowed to decide this expense")
        if item["status"] != "SUBMITTED":
            raise ValueError("already decided")
        item["status"] = new_status
        return item

    def approve(self, expense_id, manager):
        self._decide(expense_id, manager, "APPROVED")

    def reject(self, expense_id, manager, reason):
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason required")
        self._decide(expense_id, manager, "REJECTED")
