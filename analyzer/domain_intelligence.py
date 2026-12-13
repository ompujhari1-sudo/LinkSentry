import ipaddress
import dns.exception
import dns.resolver


def get_dns_records(domain, timeout=3):
    if not isinstance(domain, str) or not domain.strip():
        return {"error": "Invalid domain", "records": {}}

    domain = domain.strip().lower().rstrip(".")

    try:
        ipaddress.ip_address(domain)
        return {"error": "IP address provided instead of domain", "records": {}}
    except ValueError:
        pass

    if len(domain) > 253 or "." not in domain:
        return {"error": "Invalid domain format", "records": {}}

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    records = {}

    for record_type in ["A", "AAAA", "MX", "NS", "TXT"]:
        try:
            answers = resolver.resolve(domain, record_type)

            if record_type == "MX":
                records[record_type] = [
                    {"priority": r.preference, "server": str(r.exchange).rstrip(".")}
                    for r in answers
                ]
            else:
                records[record_type] = [r.to_text() for r in answers]

        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            records[record_type] = []

    return {"domain": domain, "records": records}
