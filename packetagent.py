import os
import csv
from datetime import datetime, timezone
import threading

from scapy.all import ARP, Ether, TCP, IP, UDP, DNS, ICMP, IPv6, Raw, Padding

class PacketAgent(object):
    '''
    A class to process the packets
    '''
    def __init__(self):
        # lock for thjread-safe csv file writes
        self.csv_lock = threading.Lock() 
        # init filenames
        self.__packets_filename__ = "packets/packets.raw"
        self.__csv_folder__ = "csv"
        self.__csv_tcpip__ = "data/tcpip.csv"
        self.__csv_arp__ = "data/arp.csv"
        self.__csv_udp__ = "data/udp.csv"
        self.__csv_ipv6__ = "data/ipv6.csv"
        self.__csv_icmp__ = "data/icmp.csv"

        # create folders if it does not exists
        os.makedirs(os.path.dirname(self.getarpcsvfilename()), exist_ok=True)
        rawpacketfile = self.getrawfilename()
        os.makedirs(os.path.dirname(rawpacketfile), exist_ok=True)

        self.createarpcsvfile()
        self.createtcpipcsvfile()
        self.createudpcsvfile()
        self.createipv6csvfile()
        self.createicmpcsvfile()

    def writecsvheader(self, filename, header):
        try:
            with self.csv_lock:
                with open(filename, "w", newline="") as csvfile:
                    writer = csv.writer(csvfile)
                    writer.writerow(header)
        except Exception as e:
            print(f"Error while creating file {filename}. {e}") 

    def createtcpipcsvfile(self):
        # if the file does not exist, write tcp/ip headers
        if not os.path.exists(self.__csv_tcpip__):
            header = [
                "pkt_time", "human_readable_time", "human_readable_time_utc", 
                "summary", "pkt_size",
                "eth_dst", "eth_src", "eth_type", 
                "ip_version", "ip_ihl", "ip_tos", "ip_len", "ip_id", "ip_flags", "ip_frag", "ip_ttl", "ip_proto", "ip_chksum", "ip_src", "ip_dst", "ip_options", 
                "tcp_sport", "tcp_dport", "tcp_seq", "tcp_ack", "tcp_dataofs", "tcp_reserved", "tcp_flags", "tcp_window", "tcp_chksum", "tcp_urgptr", "tcp_options", 
                "raw_load", "Padding_load"
            ]
            self.writecsvheader(self.gettcpipcsvfilename(), header)

    def createarpcsvfile(self):
        # if the file does not exist", "write arp headers
        if not os.path.exists(self.__csv_arp__):
            header = [
                "pkt_time", "human_readable_time", "human_readable_time_utc", 
                "summary", "pkt_size",
                "eth_dst", "eth_src", "eth_type", 
                "arp_hwtype", "arp_ptype", "arp_hwlen", "arp_plen", "arp_op", "arp_hwsrc", "arp_psrc", "arp_hwdst", "arp_pdst",
                "Padding_load"
            ]
            self.writecsvheader(self.getarpcsvfilename(), header)

    def createudpcsvfile(self):
        # if the file does not exist, write udp headers
        if not os.path.exists(self.__csv_udp__):
            header = [
                "pkt_time", "human_readable_time", "human_readable_time_utc", 
                "summary", "pkt_size",
                "eth_dst", "eth_src", "eth_type", 
                "p_version", 
                "ip_ihl", "ip_tos", "ip_len", "ip_id", "ip_flags", "ip_frag", "ip_ttl", "ip_proto", "ip_chksum", "ip_src", "ip_dst", "ip_options", 
                "udp_sport", "udp_dport", "udp_len", "udp_chksum", 
                "dns_id", "dns_qr", "dns_opcode", "dns_aa", "dns_tc", "dns_rd", "dns_ra", "dns_z", "dns_ad", "dns_cd", "dns_rcode", "dns_qdcount", "dns_ancount", "dns_nscount", "dns_arcount", "dns_question_record", "dns_soa_resource_record"
            ]
            self.writecsvheader(self.getudpcsvfilename(), header)

    def createipv6csvfile(self):
        # if the file does not exist, write ipv6 headers
        if not os.path.exists(self.__csv_ipv6__):
            header = [
                "pkt_time", "human_readable_time", "human_readable_time_utc", 
                "summary", "pkt_size",
                "eth_dst", "eth_src", "eth_type", 
                "ipv6_version", "ipv6_tc", "ipv6_fl", "ipv6_plen", "ipv6_nh", "ipv6_hlim", "ipv6_src", "ipv6_dst", 
                "udp_sport", "udp_dport", "udp_len", "udp_chksum", 
                "raw_load", "padding_load"
            ]
            self.writecsvheader(self.getipv6csvfilename(), header)
    
    def createicmpcsvfile(self):
        # if the file does not exist, write icmp headers
        if not os.path.exists(self.__csv_icmp__):
            header = [
                "pkt_time", "human_readable_time", "human_readable_time_utc", 
                "summary", "pkt_size",
                "eth_dst", "eth_src", "eth_type", 
                "ip_version", "ip_ihl", "hex(ip_tos)", "ip_len", "ip_id", "ip_flags", "ip_frag", "ip_ttl", "ip_proto", "ip_chksum", "ip_src", "ip_dst", "ip_options", 
                "icmp_type", "icmp_code", "icmp_chksum", "icmp_reserved", "icmp_length", "icmp_nexthopmtu", "icmp_unused", "icmp_extpad", "icmp_ext", 
                "ipinicmp_version", "ipinicmp_ihl", "hex(ipinicmp_tos)", "ipinicmp_len", "ipinicmp_id", "ipinicmp_flags", "ipinicmp_frag", "ipinicmp_ttl", "ipinicmp_proto",
                "ipinicmp_chksum", "ipinicmp_src", "ipinicmp_dst", "ipinicmp_options",
                "udpinicmp_sport", "udpinicmp_dport", "udpinicmp_len", "udpinicmp_chksum"
                ]
            self.writecsvheader(self.geticmpcsvfilename(), header)

    def geticmpcsvfilename(self):
        return self.__csv_icmp__
    
    def getipv6csvfilename(self):
        return self.__csv_ipv6__
    
    def getudpcsvfilename(self):
        return self.__csv_udp__
    
    def gettcpipcsvfilename(self):
        return self.__csv_tcpip__

    def getarpcsvfilename(self):
        return self.__csv_arp__
        
    def getrawfilename(self):
        return self.__packets_filename__
    
    def getcsvfoldername(self):
        return self.__csv_folder__
    
    def savepacket(self, packet):
        if packet:
            with open(self.getrawfilename(), "a+") as rawfile:
                rawfile.write(str(packet) + "\n")
                rawfile.write(str(packet.show(dump=True)) + "\n")

    def writecsvrow(self, filename, row):
        try:
            with self.csv_lock:
                    with open(self.getarpcsvfilename(), "a+", newline="") as arpcsvfile:
                            writer = csv.writer(arpcsvfile)
                            writer.writerow(row)
        except Exception as e: 
            print(f"Error while writing the row {row} to csv file {filename}. {e}")

    def writetarp(self, packet):
        eth = packet[Ether]
        arp = packet[ARP]
        padding = packet[Padding] if packet.haslayer(Padding) else None
        padding_load = "" if not padding else padding.load
        
        packettime = str(packet.time)
        humanreadabletime = datetime.fromtimestamp(packet.time).strftime("%Y-%m-%d %H:%M:%S.%f")
        humanreadabletime_utc = datetime.fromtimestamp(packet.time, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")
        summary = str(packet)
        pkt_length = len(packet)

        data = [
            packettime, humanreadabletime,  humanreadabletime_utc, 
            summary, pkt_length,
            eth.dst, eth.src, eth.type,
            arp.hwtype, arp.ptype, arp.hwlen, arp.plen, arp.op, arp.hwsrc, arp.psrc, arp.hwdst, arp.pdst,
            padding_load
        ]
        self.writecsvrow(self.getarpcsvfilename(), data)
        

    def writetcpip(self, packet):
        eth = packet[Ether]
        ip = packet[IP]
        tcp = packet[TCP]
        raw = packet[Raw] if packet.haslayer(Raw) else None
        padding = packet[Padding] if packet.haslayer(Padding) else None
        raw_load = "" if not raw else raw.load
        padding_load = "" if not padding else padding.load

        packettime = str(packet.time)        
        humanreadabletime = datetime.fromtimestamp(packet.time).strftime("%Y-%m-%d %H:%M:%S.%f")
        humanreadabletime_utc = datetime.fromtimestamp(packet.time, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")
        summary = str(packet)
        pkt_length = len(packet)
        data = f"""{packettime}, {humanreadabletime}, {humanreadabletime_utc}, {summary}, {pkt_length}, {eth.dst}, {eth.src}, {eth.type}, \
        {ip.version}, {ip.ihl}, {hex(ip.tos)}, {ip.len}, {ip.id}, {ip.flags}, {ip.frag}, {ip.ttl}, {ip.proto}, \
        {ip.chksum}, {ip.src}, {ip.dst}, {ip.options}, {tcp.sport}, {tcp.dport}, {tcp.seq}, {tcp.ack}, \
        {tcp.dataofs}, {tcp.reserved}, {tcp.flags}, {tcp.window}, \
        {tcp.chksum}, {tcp.urgptr}, {tcp.options}, {raw_load}, {padding_load}"""

        with open(self.gettcpipcsvfilename(), "a+") as tcpipcsvfile:
                tcpipcsvfile.write(data + "\n")

    def writeudp(self, packet):
        summary = str(packet)
        pkt_length = len(packet)
        packettime = str(packet.time)        
        humanreadabletime = datetime.fromtimestamp(packet.time).strftime("%Y-%m-%d %H:%M:%S.%f")
        humanreadabletime_utc = datetime.fromtimestamp(packet.time, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")
        data = f"{packettime}, {humanreadabletime}, {humanreadabletime_utc}, {summary}, {pkt_length}"
        eth = packet[Ether]
        if eth:
            data += f"""{eth.dst}, {eth.src}, {eth.type}"""
        else:
            data += ",,,"

        ip = packet[IP] if packet.haslayer(IP) else None
        if ip:
            data += f"""{ip.version}, {ip.ihl}, {hex(ip.tos)}, {ip.len}, {ip.id}, {ip.flags}, \
                         {ip.frag}, {ip.ttl}, {ip.proto}, {ip.chksum}, {ip.src}, {ip.dst}, {ip.options},"""
        else:
            data += """,,,,,,,,,,,,,"""
            
        udp = packet[UDP] if packet.haslayer(UDP) else None
        if udp:
            data += f"""{udp.sport}, {udp.dport}, {udp.len}, {udp.chksum},"""
        else:
            data += ",,,,"

        dns = packet[DNS] if packet.haslayer(DNS) else None
        if dns:
            data += f"{dns.id}, {dns.qr}, {dns.opcode}, {dns.aa}, {dns.tc}, {dns.rd}, {dns.ra}, {dns.z}, {dns.ad}, {dns.cd}, {dns.rcode}, \
            {dns.qdcount}, {dns.ancount}, {dns.nscount}, {dns.arcount},"
        else:
            data += ",,,,,,,,,,,,,,,"

        dns_question_record = ""
        dns_soa_record = "" 
        data += f"""{dns_question_record}, {dns_soa_record}"""        
        try:
            with open(self.getudpcsvfilename(), "a+") as udpcsvfile:
                udpcsvfile.write(data + "\n")
        except Exception as e:
            print(f"Exception occured while writing udp csv file. {e}")
        '''
        quesionrecord = packet['DNS Question Record'] if packet.haslayer('DNS Question Record') else None
        if quesionrecord:
            dns_question_record = f"""qname={quesionrecord.qname} qtype={quesionrecord.qtype} \
            unicastresponse={quesionrecord.unicastresponse} qclass={quesionrecord.qclass}"""

        soarecord = packet['DNS SOA Resource Record'] if packet.haslayer['DNS SOA Resource Record'] else None
        if soarecord:
            dns_soa_record = f"""rrname={soarecord.rrname} type={soarecord.type} \
            rclass={soarecord.rclass} ttl={soarecord.ttl} rdlen={soarecord.rdlen} \
            mname={soarecord.mname} rname={soarecord.rname} serial={soarecord.serial} \
            refresh={soarecord.refresh} retry={soarecord.retry} \
            expire={soarecord.expire} minimum={soarecord.minimum}"""
        '''

    def writeipv6(self, packet):
        eth = packet[Ether]
        ipv6 = packet[IPv6]
                
        packettime = str(packet.time)        
        humanreadabletime = datetime.fromtimestamp(packet.time).strftime("%Y-%m-%d %H:%M:%S.%f")
        humanreadabletime_utc = datetime.fromtimestamp(packet.time, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")
        summary = str(packet)
        pkt_length = len(packet)
        data = f"""{packettime}, {humanreadabletime}, {humanreadabletime_utc}, {summary}, {pkt_length}, {eth.dst}, {eth.src}, {eth.type}, \
        {ipv6.version}, {ipv6.tc}, {ipv6.fl}, {ipv6.plen}, {ipv6.nh}, {ipv6.hlim}, {ipv6.src}, {ipv6.dst}, """
        udp = packet[UDP] if packet.haslayer(UDP) else None
        if udp:
            data += f"""{udp.sport}, {udp.dport}, {udp.len}, {udp.chksum}, """
        else:
            data += ",,,,"
        
        raw = packet[Raw] if packet.haslayer(Raw) else None
        raw_load = "" if not raw else raw.load
        padding = packet[Padding] if packet.haslayer(Padding) else None
        padding_load = "" if not padding else padding.load
        data += f"""{raw_load}, {padding_load}"""
        with open(self.getipv6csvfilename(), "a+") as udpcsvfile:
                udpcsvfile.write(data + "\n") 

    def writeicmp(self, packet):
        packettime = str(packet.time)        
        humanreadabletime = datetime.fromtimestamp(packet.time).strftime("%Y-%m-%d %H:%M:%S.%f")
        humanreadabletime_utc = datetime.fromtimestamp(packet.time, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")
        summary = str(packet)
        pkt_length = len(packet)
        eth = packet[Ether]
        ip = packet[IP]
        icmp = packet[ICMP]
        ipinicmp = packet['IP in ICMP'] if packet.haslayer('IP in ICMP') else None
        udpinicmp = packet['UDP in ICMP'] if packet.haslayer('UDP in ICMP') else None
    
        
        data = f"""{packettime}, {humanreadabletime}, {humanreadabletime_utc}, {summary}, {pkt_length}, {eth.dst}, {eth.src}, {eth.type}, \
        {ip.version}, {ip.ihl}, {hex(ip.tos)}, {ip.len}, {ip.id}, {ip.flags}, {ip.frag}, {ip.ttl}, {ip.proto}, \
        {ip.chksum}, {ip.src}, {ip.dst}, {ip.options}, \
        {icmp.type}, {icmp.code}, {icmp.chksum}, {icmp.reserved}, {icmp.length}, {icmp.nexthopmtu}, {icmp.unused}, {icmp.extpad}, {icmp.ext},"""
        if not ipinicmp:
            data += ",,,,,,,,,,,,,"
        else:
            data += f"""{ipinicmp.version}, {ipinicmp.ihl}, {hex(ipinicmp.tos)}, {ipinicmp.len}, {ipinicmp.id}, {ipinicmp.flags}, {ipinicmp.frag}, {ipinicmp.ttl}, {ipinicmp.proto}, \
        {ipinicmp.chksum}, {ipinicmp.src}, {ipinicmp.dst}, {ipinicmp.options},"""
        if not udpinicmp:
            data += ",,,,"
        else:
            data += f"""{udpinicmp.sport}, {udpinicmp.dport}, {udpinicmp.len}, {udpinicmp.chksum},"""
    
        raw = packet[Raw] if packet.haslayer(Raw) else None
        raw_load = "" if not raw else raw.load
        
        padding = packet[Padding] if packet.haslayer(Padding) else None
        padding_load = "" if not padding else padding.load
    
        data += f"""{raw_load}, {padding_load}"""

        with open(self.geticmpcsvfilename(), "a+") as icmpcsvfile:
                icmpcsvfile.write(data + "\n")

    def process(self, packet): 
        # store the raw packets
        self.savepacket(packet)

        eth = packet[Ether] if packet.haslayer(Ether) else None
        arp = packet[ARP] if packet.haslayer(ARP) else None
        ip = packet[IP] if packet.haslayer(IP) else None
        tcp = packet[TCP] if packet.haslayer(TCP) else None
        udp = packet[UDP] if packet.haslayer(UDP) else None
        dns = packet[DNS] if packet.haslayer(DNS) else None 
        ipv6 = packet[IPv6] if packet.haslayer(IPv6) else None
        icmp = packet[ICMP] if packet.haslayer(ICMP) else None

        if tcp and ip: 
            self.writetcpip(packet)
            return
        if arp and eth:
            self.writetarp(packet)
            return
        if dns and udp:
            self.writeudp(packet)
            return
        if ipv6 and udp:
            self.writeipv6(packet)
            return
        if icmp and ip:
            self.writeicmp(packet)
            return

