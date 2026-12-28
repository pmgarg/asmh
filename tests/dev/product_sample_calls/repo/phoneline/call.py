"""What a telephone call goes through, and the messages of a session."""

STEPS = {("IDLE", "dial"): "DIALING", ("DIALING", "answer"): "CONNECTED", ("DIALING", "hangup"): "IDLE",
         ("CONNECTED", "hangup"): "IDLE"}


def states(events):
    """The states a call passes, the first one included; an event that is not possible in a state changes nothing."""
    seen = ["IDLE"]
    for e in events:
        seen.append(STEPS.get((seen[-1], e), seen[-1]))
    return seen


def session(chunks):
    """The messages both sides exchange to transfer ``chunks`` pieces of data."""
    return ["HELLO", "AUTH", *["DATA"] * chunks, "BYE"]
