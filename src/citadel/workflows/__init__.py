"""Workflow definitions and the activity modules they reach through Temporal.

This package imports nothing on purpose (#248). The sandbox imports a workflow
module, and the edge used to import the package for two names; a package-level
import here reached the activities, which pull the detector, Qdrant, the model
client and the eval graders. Registration lives in `citadel.worker`, the only
caller that needs it, and the payloads it moves live in `citadel.contracts`.
"""
