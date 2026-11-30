ALLOWED_INSTANCES = {
    "original": "http://127.0.0.1:3000",
    "patched": "http://127.0.0.1:3001",
}


def base_url(instance):
    """Resolve an instance name to its allowed base URL only."""
    if instance not in ALLOWED_INSTANCES:
        raise ValueError(f"Instance not allowed: {instance}")
    return ALLOWED_INSTANCES[instance]
