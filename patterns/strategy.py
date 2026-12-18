class PriorityStrategy:

    def process(self):
        raise NotImplementedError


class LowPriorityStrategy(PriorityStrategy):

    def process(self):
        return "This ticket will be handled in normal order."


class MediumPriorityStrategy(PriorityStrategy):

    def process(self):
        return "This ticket will be handled with increased priority."


class HighPriorityStrategy(PriorityStrategy):

    def process(self):
        return "This ticket will be handled as urgent."


class CriticalPriorityStrategy(PriorityStrategy):

    def process(self):
        return "CRITICAL ALERT: Immediate incident response required!"


class PriorityStrategyFactory:

    @staticmethod
    def get_strategy(priority):
        strategies = {
            "Low": LowPriorityStrategy,
            "Medium": MediumPriorityStrategy,
            "High": HighPriorityStrategy,
            "Critical": CriticalPriorityStrategy,
        }
        strategy_cls = strategies.get(priority)
        if not strategy_cls:
            raise ValueError("Unknown priority")
        return strategy_cls()