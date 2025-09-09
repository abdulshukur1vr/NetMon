import os
import sys
import signal
from queue import Queue # for thread-safe queue

import time
import threading

from scapy.all import sniff

from packetagent import PacketAgent
from netmonagent import NetMonAgent

class UserAgent(object):
    '''
    A class to manage user requests
    '''
    def __init__(self, stop_event: threading.Event):
        self.stop_event = stop_event
        self.interrupthandler()
        print("#######################################################################################")
        print("# NetMon: Hello!                                                                      #")
        print("# NetMon: My Network Monitor                                                          #")
        print("#######################################################################################")

    # handling signal
    def signalhandler(self, signum, frame):
        print(f"NetMon: user interrupt (signum:{signum} signame:{signal.Signals(signum).name}) received")
        print("NetMon: exiting the program. Bye...")
        
        # set the stop event
        self.stop_event.set()

        # exit the keepalive
        sys.exit(1)
    
    # handling user interrupts
    def interrupthandler(self):
        signal.signal(signal.SIGINT, self.signalhandler)



class PacketQueue(object):
    '''
    A class to manage the packets
    '''
    __packetq__ = None
    
    def __init__(self):
        self.__packetq__ = Queue()

    def getq(self):
        return self.__packetq__
    
    def add(self, packet):
        # adds the packet to the right
        self.getq().put(packet)        

    def get(self):
        q = self.getq()
        packet = None
        if q:
            packet = q.get()
        return packet
    


class PacketSniffer(object):
    '''
    A class to packet sniffing
    '''
    def __init__(self, pq: PacketQueue, stop_event: threading.Event):
        self.stop_event = stop_event
        self.pq = pq

    # call back function for packet sniffer
    def packet_callback(self, packet):
        if packet:
            self.pq.add(packet)

    # packet sniffing
    def sniff(self):
        try:
            # Capture packets
            while not self.stop_event.is_set():
                sniff(
                    prn=self.packet_callback, 
                    count=0, 
                    timeout=1) # 0 means indefinitely
        except Exception as e:
            print(f"exception occured in packet sniffing. {e}")
            self.stop_event.set()



class PacketProcessor(object):
    '''
    A class to process the packets
    '''
    def __init__(self, pq: PacketQueue, pa: PacketAgent, stop_event: threading.Event):
        self.stop_event = stop_event
        self.pq = pq
        self.pa = pa
    
    # function to process the packets from the Q
    def process(self):
        while not self.stop_event.is_set():
            packet = self.pq.get()
            if packet:
                self.pa.process(packet)



class ThreatMonitor(object):
    '''
    '''
    def __init__(self, nma: NetMonAgent, stop_event: threading.Event):
        self.nma = nma
        self.stop_event = stop_event

    def monitor(self):    
        try:
            while not self.stop_event.is_set():
                print("calling nma monitor") 
                self.nma.monitor()
                time.sleep(120) # in seconds
        except Exception as e:
            print(f"exception occured in monitor. {e}")
            self.stop_event.set()


# main function
def main():
    # a queue to hold the packets so packets can be added or removed
    pq = PacketQueue()
    # stop event
    stop_event = threading.Event()

    # initialize user agent and start signalhandler
    UserAgent(stop_event)
    pa = PacketAgent()
    pn = PacketSniffer(pq, stop_event)
    pp = PacketProcessor(pq, pa, stop_event)

    nma = NetMonAgent()
    tm = ThreatMonitor(nma, stop_event)
    
    # packets sniffing thread
    pst = threading.Thread(target=pn.sniff)
    # packets processing thread
    ppt = threading.Thread(target=pp.process)
    # network monitoring thread
    tmt = threading.Thread(target=tm.monitor)

    # start threads
    pst.start()
    ppt.start()
    tmt.start()

    try:
        pst.join()
        ppt.join()
        tmt.join()
    except KeyboardInterrupt:
        stop_event.set()
        pst.join()
        ppt.join()
        tmt.join()

# driver  code
if __name__ == "__main__":
    # check for root previleges required to run netmon
    if os.geteuid() != 0:
        print("Error: packet sniffing requires root previleges.")
        print("Info: run the program with root previleges")
        sys.exit(1)
    else:
        main()
    