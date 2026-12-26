"""What the device answered to a command.

A request in a capture proves that a command was sent, not that it worked.
Each decoder pairs its commands with the reply and describes the result with
the same three words, so a timeline can keep them apart:

  accepted   the device confirmed the request
  refused    the device answered with an error, exception or negative status
  no reply   nothing in the capture answers it - unknown, not a success

"accepted" is still a statement about the protocol. Whether the process moved
is a question for a later read, a measured value or the historian.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

ACCEPTED = "accepted"
REFUSED = "refused"
NO_REPLY = "no reply"


@dataclass
class Outcome:
    status: str = NO_REPLY
    detail: str = ""
    frame: Optional[int] = None      # frame of the reply

    def text(self) -> str:
        """Short form for a table cell or the end of a sentence."""
        out = self.status
        if self.status == NO_REPLY and not self.detail:
            return "no reply in the capture"
        if self.detail:
            out += f" ({self.detail})"
        if self.frame:
            out += f", reply frame {self.frame}"
        return out

    def severity(self, when_accepted: int = 3) -> int:
        """Only a confirmed command counts as impact in a timeline."""
        return when_accepted if self.status == ACCEPTED else min(2, when_accepted)
