"""Fixed next steps for each technique. People wrote these, not the AI: a small AI gave wrong advice here during testing."""
STEPS = {
    "T1136.001": ["Delete the new administrator account on the device", "Compare the running configuration with the last trusted backup"],
    "T1602.002": ["Change every password and key stored in the stolen configuration", "Allow device sign-in only from the management network"],
    "T1685": ["Turn logging back on and find out who turned it off", "Look for activity during the time without logs"],
    "T1557.002": ["Find the switch port of the machine that claims the wrong address", "Turn on Dynamic ARP Inspection for that VLAN"],
    "T1021": ["Check what the account did on each machine it reached", "Reset the password of the account"],
    "T1558.003": ["Reset the passwords of the listed service accounts to long random ones", "Turn off RC4 for service accounts"],
    "T1003.008": ["Reset the passwords of all local accounts on the machine", "Check whether the same passwords are used elsewhere"],
    "T1078.003": ["Find out how the web service was taken over", "Check the web log just before the account change"],
    "T1078": ["Reset the password of the account and end its open sessions", "Check what the account did after the sign-in"],
    "T1059.004": ["Read the commands the shell ran", "Update the vulnerable web software before reconnecting the machine"],
    "T1546.003": ["Remove the WMI entry that starts the malware", "Look for the same entry on other machines"],
    "T1547.001": ["Remove the Run key and keep a copy of the file it starts", "Look for the same key on other machines"],
    "T1071.004": ["Find the program on the machine that sends these DNS requests", "Block the domain on the DNS server"],
    "T1110.003": ["Check if any of the tried accounts signed in successfully", "Turn on multi-factor sign-in for the tried accounts"],
    "T1110.001": ["Check if the attacker ever signed in successfully", "Allow only key sign-in or trusted addresses for this service"],
}
GENERAL = ["Confirm the listed evidence", "Check what the affected accounts did next", "Approve or reject the proposed action"]


def next_steps(techniques):
    """The most serious technique first (the order of STEPS), at most five steps."""
    found = [s for t in STEPS if t in techniques for s in STEPS[t][:2]]
    return (found or GENERAL)[:5]
