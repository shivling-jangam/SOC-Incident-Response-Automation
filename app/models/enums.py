from enum import Enum


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class Confidence(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class Classification(str, Enum):
    TRUE_POSITIVE = "True Positive"
    FALSE_POSITIVE = "False Positive"
    BENIGN_POSITIVE = "Benign Positive"
    UNDETERMINED = "Undetermined"


class Status(str, Enum):
    NEW = "New"
    IN_PROGRESS = "In Progress"
    PENDING = "Pending"
    ESCALATED = "Escalated"
    RESOLVED = "Resolved"
    CLOSED = "Closed"


class AlertSource(str, Enum):
    LINUX_AUTH = "Linux Authentication"
    WINDOWS_SECURITY = "Windows Security"
    PHISHING = "Phishing"
    AWS_CLOUDTRAIL = "AWS CloudTrail"
    NETWORK = "Network"
    MANUAL = "Manual"
