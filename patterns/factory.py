from patterns.prototype import Prototype

class Ticket(Prototype):
    category = None

    def __init__(self, title, description, priority, user_id):
        self.title = title
        self.description = description
        self.priority = priority
        self.user_id = user_id


class NetworkTicket(Ticket):
    category = "Network"


class HardwareTicket(Ticket):
    category = "Hardware"


class SoftwareTicket(Ticket):
    category = "Software"

class SecurityTicket(Ticket):
    category = "Security Incident"


class TicketFactory:
    @staticmethod
    def create_ticket(category, title, description, priority, user_id):
        mapping = {
            "Network": NetworkTicket,
            "Hardware": HardwareTicket,
            "Software": SoftwareTicket,
            "Security Incident": SecurityTicket,
        }
        cls = mapping.get(category)
        if not cls:
            raise ValueError("Unknown ticket category")
        return cls(title, description, priority, user_id)
