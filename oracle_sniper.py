"""
OCI Always Free A1 "sniper".

Keeps trying to launch a VM.Standard.A1.Flex instance until Oracle has capacity,
then emails you the details. Designed to run from GitHub Actions on a cron, but
works the same on any Linux box.

SAFE FOR PUBLIC REPOS: GitHub Actions logs of a public repo are public, so this
script never prints OCIDs, IPs, emails or names of your resources. Everything
it logs goes through redact(), and the sensitive details are sent only by email.

All configuration comes from environment variables (see README.md).
"""

import os
import re
import smtplib
import sys
import time
import uuid
from email.message import EmailMessage

import oci

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"

# --------------------------------------------------------------------------- #
# Redaction - nothing identifying may reach the (public) log
# --------------------------------------------------------------------------- #

_REDACT_PATTERNS = [
    (re.compile(r"ocid1\.[A-Za-z0-9._-]+"), "ocid1.***"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "x.x.x.x"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "***@***"),
    (re.compile(r"\b[A-Za-z0-9]{4}:[A-Z]{2}-[A-Z]+-\d-(AD-\d)\b"), r"****:\1"),
    (re.compile(r"(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", re.I), "**:**"),
    (re.compile(r"-----BEGIN[\s\S]*?-----END[^-]*-----"), "[private key]"),
    (re.compile(r"https?://\S+"), "[url]"),  # SDK errors embed OCIDs in URLs
]


def redact(text):
    text = str(text)
    for pattern, repl in _REDACT_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def mask(value):
    """Ask GitHub to mask a value we discovered at runtime (belt and braces)."""
    if IN_GITHUB and value:
        print(f"::add-mask::{value}", flush=True)


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {redact(msg)}", flush=True)


def fail(msg):
    log(f"ERROR: {msg}")
    sys.exit(1)


def describe_error(err):
    """Short, safe description of an OCI ServiceError (its str() leaks OCIDs)."""
    return redact(f"HTTP {err.status} {err.code}: {err.message}")


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #


def env(name, default=None, required=False):
    value = os.environ.get(name, "").strip()
    if not value:
        if required:
            fail(f"Missing required setting: {name}")
        return default
    return value


def parse_shapes(raw):
    """'2:12,1:6' -> [(2.0, 12.0), (1.0, 6.0)]"""
    shapes = []
    try:
        for part in raw.split(","):
            if part.strip():
                ocpus, mem = part.strip().split(":")
                shapes.append((float(ocpus), float(mem)))
    except ValueError:
        fail("SHAPE_CONFIGS must look like '2:12,1:6'")
    if not shapes:
        fail("SHAPE_CONFIGS is empty")
    return shapes


TENANCY = env("OCI_TENANCY_OCID", required=True)
OCI_CONFIG = {
    "user": env("OCI_USER_OCID", required=True),
    "tenancy": TENANCY,
    "fingerprint": env("OCI_FINGERPRINT", required=True),
    "key_content": env("OCI_PRIVATE_KEY", required=True),
    "region": env("OCI_REGION", "ap-mumbai-1"),
}
if env("OCI_KEY_PASSPHRASE"):
    OCI_CONFIG["pass_phrase"] = env("OCI_KEY_PASSPHRASE")

COMPARTMENT = env("OCI_COMPARTMENT_OCID", required=True)
APPROVED = env("PROVISION_APPROVED", "false").lower() == "true"
SSH_PUBLIC_KEY = env("SSH_PUBLIC_KEY", required=True)
if "PRIVATE KEY" in SSH_PUBLIC_KEY or not SSH_PUBLIC_KEY.startswith(("ssh-", "ecdsa-")):
    fail("SSH_PUBLIC_KEY must be the contents of your .pub file (starts with 'ssh-rsa'). "
         "It looks like a private key was pasted - never use the private key here.")

SUBNET_OCID = env("OCI_SUBNET_OCID", required=True)
NSG_OCID = env("OCI_NSG_OCID")
IMAGE_OCID = env("OCI_IMAGE_OCID", required=True)
AVAILABILITY_DOMAIN = env("OCI_AVAILABILITY_DOMAIN")  # auto-detected if empty

SHAPE = env("SHAPE", "VM.Standard.A1.Flex")
# Tried in order on every attempt: biggest free size first, then smaller ones.
SHAPE_CONFIGS = parse_shapes(env("SHAPE_CONFIGS", "2:12"))
# Fixed shapes (e.g. VM.Standard.E2.1.Micro) take no size; try them once per attempt.
IS_FLEX = SHAPE.endswith(".Flex")
if not IS_FLEX:
    SHAPE_CONFIGS = [(0, 0)]
BOOT_VOLUME_GB = int(env("BOOT_VOLUME_GB", "100"))
DISPLAY_NAME = env("DISPLAY_NAME", "syventro-production")
SECONDARY_VOLUME_GB = int(env("SECONDARY_VOLUME_GB", "100"))
OS_NAME = env("OS_NAME", "Canonical Ubuntu")
OS_VERSION = env("OS_VERSION", "24.04")

RETRY_INTERVAL = int(env("RETRY_INTERVAL_SECONDS", "60"))
RUN_MINUTES = float(env("RUN_MINUTES", "25"))  # how long one run keeps trying

SMTP_HOST = env("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(env("SMTP_PORT", "465"))
SMTP_USER = env("SMTP_USER")
SMTP_PASS = env("SMTP_PASS")
EMAIL_TO = env("EMAIL_TO", SMTP_USER)

NO_RETRY = oci.retry.NoneRetryStrategy()
if (OCI_CONFIG["region"] != "ap-mumbai-1" or SHAPE != "VM.Standard.A1.Flex"
        or SHAPE_CONFIGS != [(2.0, 12.0)] or DISPLAY_NAME != "syventro-production"
        or BOOT_VOLUME_GB != 100 or SECONDARY_VOLUME_GB != 100):
    fail("Configuration differs from the approved Syventro Mumbai 2/12, 100+100 GB plan.")
if RETRY_INTERVAL < 60 or not 0 < RUN_MINUTES <= 25:
    fail("Retry interval must be at least 60 seconds and run duration 1–25 minutes.")

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def set_github_output(key, value):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def send_email(subject, body):
    if not (SMTP_USER and SMTP_PASS and EMAIL_TO):
        log("Email not configured (SMTP_USER / SMTP_PASS / EMAIL_TO) - skipping email.")
        return
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_USER
    msg["To"] = EMAIL_TO
    msg.set_content(body)
    try:
        if SMTP_PORT == 465:
            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30) as s:
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        else:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as s:
                s.starttls()
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        log("Email sent.")
    except Exception as exc:  # never let email failure hide a created instance
        log(f"Email failed: {type(exc).__name__}: {exc}")


def is_capacity_error(err):
    return "capacity" in f"{err.code} {err.message}".lower()


def find_existing_instance(compute):
    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances, compartment_id=COMPARTMENT, display_name=DISPLAY_NAME
    ).data
    active = [i for i in instances if i.lifecycle_state != "TERMINATED"]
    if len(active) > 1:
        fail("Multiple matching instances; inspect OCI before proceeding.")
    return active[0] if active else None


def pick_availability_domain(identity):
    if AVAILABILITY_DOMAIN:
        return AVAILABILITY_DOMAIN
    ads = identity.list_availability_domains(compartment_id=TENANCY).data
    if not ads:
        fail("No availability domains found - check region / credentials.")
    mask(ads[0].name)
    return ads[0].name


def production_target(identity, compute, network):
    compartment = identity.get_compartment(COMPARTMENT).data
    if compartment.name.lower() != "syventro-production" or compartment.lifecycle_state != "ACTIVE":
        fail("Configured compartment is not the active Syventro-Production compartment.")
    regions = identity.list_region_subscriptions(TENANCY).data
    if not any(r.region_name == OCI_CONFIG["region"] and r.is_home_region for r in regions):
        fail("Mumbai is not the tenancy home region; Always Free eligibility is not assured.")
    subnet = network.get_subnet(SUBNET_OCID).data
    vcn = network.get_vcn(subnet.vcn_id).data
    if (subnet.compartment_id != COMPARTMENT or subnet.display_name != "syventro-public-subnet"
            or vcn.display_name != "syventro-vcn" or subnet.lifecycle_state != "AVAILABLE"
            or subnet.prohibit_public_ip_on_vnic or subnet.prohibit_internet_ingress
            or not has_internet_route(network, subnet.route_table_id)):
        fail("Configured subnet is not the existing internet-connected Syventro public subnet.")
    if NSG_OCID:
        groups = [network.get_network_security_group(NSG_OCID).data]
    else:
        groups = oci.pagination.list_call_get_all_results(network.list_network_security_groups,
            compartment_id=COMPARTMENT, vcn_id=subnet.vcn_id).data
    groups = [g for g in groups if g.display_name == "syventro-production-nsg"
              and g.vcn_id == subnet.vcn_id and g.compartment_id == COMPARTMENT
              and g.lifecycle_state == "AVAILABLE"]
    if len(groups) != 1:
        fail("Expected exactly one existing Syventro production NSG.")
    image = compute.get_image(IMAGE_OCID).data
    if not image.display_name.startswith("Canonical-Ubuntu-24.04-aarch64-"):
        fail("Configured image is not the Ubuntu 24.04 ARM image.")
    ad = subnet.availability_domain or pick_availability_domain(identity)
    if AVAILABILITY_DOMAIN and ad != AVAILABILITY_DOMAIN:
        fail("Configured availability domain does not match the subnet.")
    log("Validated existing production compartment, public subnet, NSG, ARM image and home region.")
    return ad, subnet.id, groups[0].id, image.id


def has_internet_route(network, route_table_id):
    try:
        rules = network.get_route_table(route_table_id).data.route_rules or []
    except oci.exceptions.ServiceError:
        return False
    return any(r.network_entity_id and r.network_entity_id.startswith("ocid1.internetgateway")
               and r.destination == "0.0.0.0/0" for r in rules)


def public_ip_of(compute, network, instance_id):
    atts = compute.list_vnic_attachments(
        compartment_id=COMPARTMENT, instance_id=instance_id
    ).data
    for att in atts:
        if att.lifecycle_state == "ATTACHED":
            vnic = network.get_vnic(att.vnic_id).data
            if vnic.public_ip:
                return vnic.public_ip
    return None


def wait_until_running(compute, instance_id, timeout=600):
    end = time.time() + timeout
    state = None
    while time.time() < end:
        state = compute.get_instance(instance_id).data.lifecycle_state
        if state in ("RUNNING", "TERMINATED", "TERMINATING"):
            return state
        time.sleep(10)
    return state


def ensure_secondary_volume(compute, storage, instance):
    """Reuse one named disk and attachment; never delete, resize, or format anything."""
    name = DISPLAY_NAME + "-backup"
    vols = oci.pagination.list_call_get_all_results(storage.list_volumes,
        compartment_id=COMPARTMENT, availability_domain=instance.availability_domain).data
    matches = [v for v in vols if v.display_name == name and v.lifecycle_state != "TERMINATED"]
    if len(matches) > 1:
        fail("Multiple matching secondary disks; manual review required.")
    if matches:
        vol = matches[0]
        if int(vol.size_in_gbs) != SECONDARY_VOLUME_GB:
            fail("Existing secondary disk has an unexpected size.")
    else:
        vol = storage.create_volume(oci.core.models.CreateVolumeDetails(
            compartment_id=COMPARTMENT, availability_domain=instance.availability_domain,
            display_name=name, size_in_gbs=SECONDARY_VOLUME_GB, vpus_per_gb=10,
            is_auto_tune_enabled=False), retry_strategy=NO_RETRY,
            opc_retry_token=str(uuid.uuid4())).data
        log("Secondary disk creation accepted.")
    vol = oci.wait_until(storage, storage.get_volume(vol.id), "lifecycle_state", "AVAILABLE",
                         max_wait_seconds=300).data
    attachments = oci.pagination.list_call_get_all_results(compute.list_volume_attachments,
        compartment_id=COMPARTMENT, volume_id=vol.id).data
    active = [a for a in attachments if a.lifecycle_state != "DETACHED"]
    if active:
        if len(active) != 1 or active[0].instance_id != instance.id:
            fail("Secondary disk is attached elsewhere or has conflicting attachments.")
        attachment = active[0]
    else:
        attachment = compute.attach_volume(oci.core.models.AttachParavirtualizedVolumeDetails(
            instance_id=instance.id, volume_id=vol.id, is_read_only=False,
            is_shareable=False, is_pv_encryption_in_transit_enabled=True),
            retry_strategy=NO_RETRY, opc_retry_token=str(uuid.uuid4())).data
    oci.wait_until(compute, compute.get_volume_attachment(attachment.id), "lifecycle_state",
                   "ATTACHED", max_wait_seconds=300)
    log("100 GB secondary disk attached (not formatted or mounted).")


def finish_instance(compute, network, storage, inst, subnet_id, nsg_id):
    state = wait_until_running(compute, inst.id)
    if state != "RUNNING":
        log("Instance not RUNNING; leaving resources untouched for next run.")
        return
    inst = compute.get_instance(inst.id).data
    if (inst.shape != SHAPE or inst.shape_config.ocpus != 2
            or inst.shape_config.memory_in_gbs != 12):
        fail("Existing instance has unexpected shape or size; not modifying it.")
    atts = compute.list_vnic_attachments(compartment_id=COMPARTMENT, instance_id=inst.id).data
    vnics = [network.get_vnic(a.vnic_id).data for a in atts if a.lifecycle_state == "ATTACHED"]
    if not any(v.is_primary and v.subnet_id == subnet_id and nsg_id in (v.nsg_ids or []) for v in vnics):
        fail("Instance primary VNIC does not match production subnet and NSG; manual review required.")
    boots = oci.pagination.list_call_get_all_results(compute.list_boot_volume_attachments,
        availability_domain=inst.availability_domain, compartment_id=COMPARTMENT, instance_id=inst.id).data
    boots = [b for b in boots if b.lifecycle_state == "ATTACHED"]
    if len(boots) != 1 or int(storage.get_boot_volume(boots[0].boot_volume_id).data.size_in_gbs) != BOOT_VOLUME_GB:
        fail("Existing boot volume is not the expected 100 GB; manual review required.")
    ensure_secondary_volume(compute, storage, inst)
    ip = public_ip_of(compute, network, inst.id)
    mask(ip)
    log("SUCCESS: production instance RUNNING and secondary disk attached.")
    send_email("Syventro instance ready", f"Public IP: {ip or 'check OCI Console'}\nOCID: {inst.id}")
    set_github_output("done", "true")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #


def run():
    identity = oci.identity.IdentityClient(OCI_CONFIG)
    compute = oci.core.ComputeClient(OCI_CONFIG)
    network = oci.core.VirtualNetworkClient(OCI_CONFIG)

    storage = oci.core.BlockstorageClient(OCI_CONFIG)
    ad, subnet_id, nsg_id, image_id = production_target(identity, compute, network)
    existing = find_existing_instance(compute)
    if not APPROVED:
        log("Read-only validation complete. Verify tenancy-wide usage, pricing, and stop other retry jobs before setting PROVISION_APPROVED=true.")
        return
    if existing:
        log("Existing matching instance found; checking readiness and secondary disk.")
        finish_instance(compute, network, storage, existing, subnet_id, nsg_id)
        return

    sizes = ", ".join(f"{o:g} OCPU/{m:g} GB" for o, m in SHAPE_CONFIGS) if IS_FLEX else "fixed size"
    log(f"Region {OCI_CONFIG['region']} | {SHAPE} | trying: {sizes}")

    deadline = time.time() + RUN_MINUTES * 60
    attempt = 0
    while True:
        existing = find_existing_instance(compute)
        if existing:
            finish_instance(compute, network, storage, existing, subnet_id, nsg_id)
            return
        attempt += 1
        wait = RETRY_INTERVAL
        limit_hits = 0

        for ocpus, mem in SHAPE_CONFIGS:
            size = f"{ocpus:g} OCPU/{mem:g} GB" if IS_FLEX else "fixed size"
            details = oci.core.models.LaunchInstanceDetails(
                compartment_id=COMPARTMENT,
                availability_domain=ad,
                display_name=DISPLAY_NAME,
                shape=SHAPE,
                shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                    ocpus=ocpus, memory_in_gbs=mem
                ) if IS_FLEX else None,
                source_details=oci.core.models.InstanceSourceViaImageDetails(
                    image_id=image_id, boot_volume_size_in_gbs=BOOT_VOLUME_GB, boot_volume_vpus_per_gb=10
                ),
                create_vnic_details=oci.core.models.CreateVnicDetails(
                    subnet_id=subnet_id, assign_public_ip=True, nsg_ids=[nsg_id]
                ),
                metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY},
            )
            try:
                inst = compute.launch_instance(details, retry_strategy=NO_RETRY, opc_retry_token=str(uuid.uuid4())).data
            except oci.exceptions.ServiceError as err:
                if err.status == 429:
                    log(f"#{attempt} rate limited (429) - backing off")
                    wait = max(RETRY_INTERVAL * 3, 300)
                    break
                if is_capacity_error(err):
                    log(f"#{attempt} {size}: out of capacity")
                    continue
                if err.code == "LimitExceeded" or "limit" in (err.message or "").lower():
                    # Quota partly used elsewhere? A smaller size may still fit.
                    log(f"#{attempt} {size}: service limit exceeded")
                    limit_hits += 1
                    if limit_hits == len(SHAPE_CONFIGS):
                        send_email(
                            "OCI sniper stopped: limit exceeded",
                            f"Every size was refused with a limit error:\n{err.message}\n\n"
                            "You probably already use your free A1 quota on another instance.",
                        )
                        set_github_output("done", "true")
                        return
                    continue
                raise

            mask(inst.id)
            log(f"Launch accepted with {size}; checking readiness.")
            finish_instance(compute, network, storage, inst, subnet_id, nsg_id)
            return

        if time.time() + wait > deadline:
            log(f"No capacity this run ({attempt} attempt(s)). Next scheduled run will retry.")
            return
        time.sleep(wait)


def main():
    # Never let a raw traceback reach the log: OCI errors embed OCIDs and URLs.
    try:
        run()
    except oci.exceptions.ServiceError as err:
        hint = ""
        if err.status in (401, 404):
            hint = " (check OCI_USER_OCID / OCI_TENANCY_OCID / OCI_FINGERPRINT / OCI_PRIVATE_KEY and policies)"
        fail(describe_error(err) + hint)
    except oci.exceptions.InvalidConfig as err:
        fields = err.args[0] if err.args and isinstance(err.args[0], dict) else {}
        fail(f"Invalid OCI config, check these secrets: {', '.join(fields) or 'unknown'}")
    except Exception as err:
        fail(f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    main()
