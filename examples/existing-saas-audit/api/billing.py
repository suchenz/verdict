# @verdict-endpoint POST /invoices/charge createInvoiceCharge
def create_invoice_charge(actor_id: str, owner_id: str, amount: int) -> dict:
    if amount <= 0:
        raise ValueError("amount must be positive")
    if actor_id != owner_id:
        raise PermissionError("forbidden")
    return {"charged": True, "amount": amount}
