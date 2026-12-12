"""Calibration harness for prompt-injection detectors.

This package is not a detector. It measures the detector you already
have: it scores a corpus of attacks buried in realistic tool outputs
plus benign traffic through your detector, sweeps the decision
threshold, and reports the threshold that meets your false-positive
budget — together with how the detector performs at its shipped
default threshold on the same traffic.
"""

__version__ = "0.1.0"
