import pandas as pd

def extract_flow_features(packet_csv):
    df = pd.read_csv(packet_csv, header=None)
    df.columns = [
        "time", "src_ip", "dst_ip",
        "tcp_sport", "tcp_dport",
        "udp_sport", "udp_dport",
        "pkt_len", "proto"
    ]

    df["src_port"] = df["tcp_sport"].fillna(df["udp_sport"])
    df["dst_port"] = df["tcp_dport"].fillna(df["udp_dport"])

    df["flow_id"] = (
        df["src_ip"].astype(str) + "-" +
        df["dst_ip"].astype(str) + "-" +
        df["src_port"].astype(str) + "-" +
        df["dst_port"].astype(str) + "-" +
        df["proto"].astype(str)
    )

    flows = df.groupby("flow_id")

    return pd.DataFrame({
        "Flow Duration": flows["time"].max() - flows["time"].min(),
        "Total Fwd Packets": flows.size(),
        "Total Length of Fwd Packets": flows["pkt_len"].sum(),
        "Fwd Packet Length Mean": flows["pkt_len"].mean(),
    }).reset_index(drop=True)
