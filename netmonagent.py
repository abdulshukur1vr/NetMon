import pandas as pd

from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler

import joblib # to load models
from datetime import datetime, timedelta

from scapy.all import sniff, IP, TCP


class NetMonAgent(object):
    '''
    A class to monitor the network anolamies
    '''

    def __init__(self, model_path=None):
        self.arpcsvfile = "data/arp.csv"
        self.tcpipcsvfile = "data/tcpip.csv"
        self.scaler = StandardScaler()

        # init the models
        self.supervised_model = None
        self.unsupervised_model = IsolationForest(contamination=0.1, random_state=42)
        if model_path:
            try:
                self.supervised_model = joblib.load(model_path)
                print(f'Info: Loaded the model successfully from {model_path}')
            except Exception as e:
                print(f"Error: failed to load the model from {model_path}. {e}")


    def getarpcsvfile(self):
        return self.arpcsvfile

    def gettcpipcsvfile(self):
        return self.tcpipcsvfile

    def extract_features_tcpip(self, packets, time_window_minutes=5):
        if not packets:
            return None

        time_threshold = datetime.now() - timedelta(minutes=time_window_minutes)

        data = {
            'src_ip' : [],
            'dst_ip' : [],
            'dst_port' : [],
            'packet_size' : [],
            'syn_flag' : [],
            'timestamp' : []
        }

        for packet in packets:
            # print(f"Info: summary - {str(packet)}")
            try:
                if IP in packet:
                    ts = datetime.fromtimestamp(float(packet.time))
                    data['src_ip'].append(packet[IP].src)
                    data['dst_ip'].append(packet[IP].dst)
                    data['dst_port'].append(packet[TCP].dport if TCP in packet else 0)
                    data['packet_size'].append(len(packet))
                    data['syn_flag'].append(1 if TCP in packet and packet[TCP].flags & 0x02 else 0 )
                    data['timestamp'].append(ts)
                else:
                    print("IP not in packet")
            except Exception as e:
                print(f"exception occured in extract_features_tcpip(). {e}")
        
        df = pd.DataFrame(data)
        if df.empty:
            print("data frame is empty. returning.")
            return None
        
        features = df.groupby('src_ip').agg({
            'dst_ip' : 'nunique',
            'dst_port' : 'nunique',
            'packet_size' : ['mean', 'sum'],
            'syn_flag' : ['sum'],
            'timestamp' : ['count']
        }).reset_index()

        features.columns = [ 'src_ip', 'unique_dst_ips', 'unique_dst_ports', 
                           'mean_packet_size',  'total_packet_size', 'syn_count', 'packet_count']

        return features

    def monitor_arp_spoofing(self):
        # monitor for ARP spoofing
        try:
            arp_df = pd.read_csv(self.getarpcsvfile())
            if not arp_df.empty:
                arp_groups = arp_df.groupby("arp_psrc")['arp_hwsrc'].nunique().reset_index(name="unique_macs")
                if not arp_groups.empty:
                    # if the unique macs are more than 1, may be arp spoofing
                    spoofs = arp_groups[arp_groups['unique_macs'] > 1]
                    if not spoofs.empty:
                        print(f"ALERT: ARP spoofing found. {spoofs}")
            else:
                print("Info: arp data is empty")
        except Exception as e:
            print(f"Error: exception occured in monitor_arp_spoofing. {e}")

    def monitor_unsupervised(self, time_out=60):
        packets = sniff(timeout=30)
        features = self.extract_features_tcpip(packets)
        if features is None:
            print("Error: No features extracted.")
            return
        else:
            print(f"features: {features}")

        try:
            X = features[['unique_dst_ips', 'unique_dst_ports', 'mean_packet_size',
                        'total_packet_size', 'syn_count', 'packet_count']]
            X_scaled = self.scaler.fit_transform(X)
            # self.unsupervised_model.fit(X_scaled)

            # Predict anomalies (-1 for anomaly, 1 for normal)
            predictions = self.unsupervised_model.predict(X_scaled)
            for idx, pred in enumerate(predictions):
                if pred == -1:
                    src_ip = features.iloc[idx]['src_ip']
                    details = (f"IP {src_ip} detected as anomaly: "
                            f"{features.iloc[idx]['unique_dst_ports']} unique ports, "
                            f"{features.iloc[idx]['syn_count']} SYN packets")
                    print(f"Info: Anomaly detected. {details} ")
            
            joblib.dump(self.unsupervised_model, 'if_model.pkl')
            joblib.dump(self.scaler, 'scaler.pkl')
            print("Unsupervised model and scaler trained and saved as if_model.pkl and scaler.pkl")
        except Exception as e:
            print(f"Error training unsupervised model: {e}")

    def monitor_supervised(self):
        if self.monitor_supervised is None:
            print("Error: supervised model is None.")
            return
        
        packets = sniff(timeout=30)
        features = self.extract_features_tcpip(packets)
        if features is None:
            print("Error: No features extracted.")
            return
        else:
            print(f"features: {features}")
        
        try:
            X = features[['unique_dst_ips', 'unique_dst_ports', 'mean_packet_size',
                        'total_packet_size', 'syn_count', 'packet_count']]
            X_scaled = self.scaler.fit_transform(X)
    
            # Predict anomalies (-1 for anomaly, 1 for normal)
            predictions = self.supervised_model.predict(X_scaled)
            probabilities = self.supervised_model.predict_proba(X_scaled) if hasattr(self.supervised_model, 'predict_proba') else None
            for idx, pred in enumerate(predictions):
                src_ip = features.iloc[idx]['src_ip']
                if pred == 1:
                    prob = probabilities[idx][1] if probabilities is not None else "N/A"
                    details = (f"IP {src_ip} detected as anomaly: "
                            f"{features.iloc[idx]['unique_dst_ports']} unique ports, "
                            f"{features.iloc[idx]['syn_count']} SYN packets, "
                            f"confidence: {prob} ")
                    print(f"Info: supervised model Anomaly detected. {details} ")
                else:
                    print(f"{src_ip} classified as normal")
        except Exception as e:
            print(f"Error in supervised model: {e}") 

    def monitor(self):
        # run all checks for any threats
        print ("inside monitor")
        self.monitor_arp_spoofing()
        print("calling monitor_unsupervised")
        self.monitor_unsupervised()
        print("calling monitor_supervised")
        self.monitor_supervised()