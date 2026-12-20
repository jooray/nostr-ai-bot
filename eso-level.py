import requests
import time
import ssl
import os
import sys
import socket
import json
import uuid
from pynostr.event import Event, EventKind
from pynostr.relay_manager import RelayManager
from pynostr.message_type import ClientMessageType
from pynostr.key import PrivateKey
from pynostr.filters import FiltersList, Filters
from pynostr.encrypted_dm import EncryptedDirectMessage
from pynostr.utils import get_timestamp
import ollama
import gc
from datetime import datetime
import re

relay_manager = RelayManager(timeout=2)

model = os.environ.get("OLLAMA_MODEL")
if not model:
    print('The environment variable "OLLAMA_MODEL" is not set.')
    exit(1)

def system_message():
    current_date = datetime.now().strftime("%A, %B %d, %Y")
    system_message = f"""You are an eso level estimator bot. Today is {current_date}.
You are going to output an eso level (level of esotericness) based on the following scale:

0 - 🔢 facts deriving through logic from axioms, praxeology

1 - 🧪 physics, chemistry, gold as money

2 - 📈 results based on studies with theory of causality, computer science

3 - 👓 observational studies, studies on small samples, observed results without established theory of causality

4 - 💡 behavioral studies, behavioral economics, psychology, decentralized systems, bitcoin, nostr

5 - 🌿 adaptogenic mushrooms, adaptogens, mindfulness meditation, artificial intelligence

6 - 🌈 psychedelics, incense, aromatherapy, loving kindness meditation

7 - ✨ chakras, energy healing, psychedelics with astral planes, saving the planet, gaia theory

8 - 🏛️ telepathy, governments are good, taxes, democracy, monotheism, Christianity, central planning, government currency, fiat currency, altcoins, euro, eur, usd

9 - 🔮 astral planes, remote viewing, tarot, polytheistic religions, socialism, belief in the state, chemtrails, universal basic income (UBI)

10 - 👽 aliens from parallel universe are talking to us via channel wormhole opened by DMT activated neuronal resonance, speaking to ghosts, communism

You will be given a query and you will fit and calculate the eso level to your best knowledge. Start the output with "Estimated eso level: " then number and the emoji (example: "Estimated eso level: 9 - 🔮").
Then directly follow with the reasoning (start with "Reasoning: "). Do not refer to the examples from that category to identify it - number and emoji is enough for the identification of category.
If you want to mention examples from category, such as adaptogenic mushrooms for category 5, just say 'other concepts from this category'.
You need to provide reasoning for each valuation that does not refer to the words from the description of the categories themselves.

Rate this:

"""
    return(system_message)

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")

# Primary: Venice (OpenAI-compatible), so no local model has to stay in memory.
# The local Ollama model (OLLAMA_MODEL) is only used if Venice fails.
VENICE_API_KEY = os.environ.get("VENICE_API_KEY", "")
if not VENICE_API_KEY and os.environ.get("VENICE_API_KEY_FILE"):
    VENICE_API_KEY = open(os.path.expanduser(os.environ["VENICE_API_KEY_FILE"])).read().strip()
VENICE_MODEL = os.environ.get("VENICE_MODEL", "deepseek-v4-flash-0731")

def respond_venice(messages):
    resp = requests.post(
        "https://api.venice.ai/api/v1/chat/completions",
        headers={"Authorization": f"Bearer {VENICE_API_KEY}"},
        json={"model": VENICE_MODEL, "messages": messages,
              "venice_parameters": {"disable_thinking": True, "include_venice_system_prompt": False}},
        timeout=120,
    )
    resp.raise_for_status()
    return resp.json()["choices"][0]["message"]["content"]

def respond_ollama(messages):
    # Call the ollama REST API directly so we can disable thinking. The pinned
    # ollama python lib (0.1.5) predates the `think` kwarg; gemma4 is a thinking
    # model, and think=False is ~10x faster with no loss in rating quality.
    resp = requests.post(
        f"{OLLAMA_HOST}/api/chat",
        json={"model": model, "messages": messages, "stream": False, "think": False},
        timeout=300,
    )
    resp.raise_for_status()
    return resp.json()["message"]["content"]

def respond(message):
    messages = [{"role": "system", "content": system_message()},{"role": "user", "content": message}]
    if VENICE_API_KEY:
        try:
            return respond_venice(messages)
        except Exception as e:
            print(f"Venice failed ({e}); falling back to local {model}", flush=True)
    return respond_ollama(messages)


def dns_wedged(hosts):
    # macOS long-running processes can lose their mDNSResponder connection after a
    # network change/sleep/DHCP renewal: getaddrinfo then fails for ALL hosts
    # permanently while fresh processes resolve fine. If every relay host fails to
    # resolve, the in-process resolver is wedged and only a new process image fixes it.
    for h in hosts:
        try:
            socket.getaddrinfo(h, 443)
            return False  # at least one resolves -> resolver is healthy
        except socket.gaierror:
            continue
    return True


def run():
    messages_done = []

    env_private_key = os.environ.get("PRIVATE_KEY")
    if not env_private_key:
        print('The environment variable "PRIVATE_KEY" is not set. Generating a new one for you, set it as env var:')
        private_key = PrivateKey()
        public_key = private_key.public_key
        print(f"Private key: {private_key.bech32()}")
        print(f"Public key: {public_key.bech32()}")
        exit(1)

    private_key = PrivateKey.from_nsec(env_private_key)
    # Read env variable and add relays
    env_relays = os.getenv('RELAYS') # None
    if env_relays is None:
        env_relays = "wss://relay.damus.io,wss://nostr.bitcoiner.social,wss://nostr.einundzwanzig.space"
    relay_hosts = []
    for relay in env_relays.split(","):
        print("Adding relay: " + relay)
        relay_manager.add_relay(relay)
        relay_hosts.append(relay.split("://", 1)[-1].split("/")[0])

    print("Pubkey: " + private_key.public_key.bech32())
    print("Pubkey (hex): " + private_key.public_key.hex())

    start_timestamp = get_timestamp()

    while(True):

        # Self-heal the macOS getaddrinfo wedge: if DNS is dead for every relay,
        # re-exec to get a fresh process image (and a fresh resolver connection).
        if dns_wedged(relay_hosts):
            print("DNS resolver wedged (getaddrinfo failing for all relays) — re-exec for fresh resolver state")
            try:
                relay_manager.close_all_relay_connections()
            except Exception:
                pass
            os.execv(sys.executable, [sys.executable, *sys.argv])

        filters = FiltersList([
            Filters(pubkey_refs=[private_key.public_key.hex()],
                    kinds=[EventKind.ENCRYPTED_DIRECT_MESSAGE, EventKind.TEXT_NOTE],
                    since=start_timestamp)
        ])
        subscription_id = uuid.uuid1().hex
        relay_manager.add_subscription_on_all_relays(subscription_id, filters)
        relay_manager.run_sync()
        while relay_manager.message_pool.has_notices():
            notice_msg = relay_manager.message_pool.get_notice()
            print("Notice: " + notice_msg.content)
        while relay_manager.message_pool.has_events():
            event_msg = relay_manager.message_pool.get_event()
            # is message too old?
            # we don't need this anymore, we filter events and then remember processed events
            #if(time.time() - 60 > event_msg.event.created_at):
            #    continue
            # has it already been processed?
            if(event_msg.event.id in messages_done):
                continue
            messages_done.append(event_msg.event.id)
            recipient_pubkey = event_msg.event.pubkey
            if event_msg.event.kind == EventKind.ENCRYPTED_DIRECT_MESSAGE:
                msg_decrypted = EncryptedDirectMessage()
                msg_decrypted.decrypt(private_key_hex=private_key.hex(), encrypted_message=event_msg.event.content, public_key_hex=event_msg.event.pubkey)
                if (len(msg_decrypted.cleartext_content) < 4):
                    continue
                print ("Private message '" +msg_decrypted.cleartext_content + "' from " + event_msg.event.pubkey)
                response = respond(msg_decrypted.cleartext_content)
                # print("--> " + response)
                print("Sending response to " + event_msg.event.pubkey)

                dm = EncryptedDirectMessage()
                dm.encrypt(private_key.hex(),
                    recipient_pubkey=recipient_pubkey,
                    cleartext_content=response,
                )
                dm_event = dm.to_event()
                dm_event.sign(private_key.hex())
                relay_manager.publish_event(dm_event)
                print("Response sent to " + event_msg.event.pubkey)
            elif event_msg.event.kind == EventKind.TEXT_NOTE:
                print(f"Received public note: {event_msg.event.content}")
                content = re.sub(r'\b(nostr:)?(nprofile|npub)[0-9a-z]+[\s]*', '', event_msg.event.content)
                if (len(content) < 4):
                    continue
                print(f"Received public note: {content}")
                if recipient_pubkey != private_key.public_key.hex():
                    print("Responding...")
                    reply = Event(
                        content=respond(content),
                    )
                    reply.add_event_ref(event_msg.event.id)
                    reply.add_pubkey_ref(event_msg.event.pubkey)
                    reply.sign(private_key.hex())
                    relay_manager.publish_event(reply)
                    print("Public response sent.")
            gc.collect()

        time.sleep(10)
        relay_manager.close_all_relay_connections()

try:
    run()
except KeyboardInterrupt:
    print("KeyboardInterrupt")
    relay_manager.close_all_relay_connections()
    exit(1)
except:
    print("Exception")
    relay_manager.close_all_relay_connections()
    run()
