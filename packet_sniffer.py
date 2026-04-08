#!/usr/bin/env python3
"""
Packet Sniffer with GUI
A network packet capture tool with graphical user interface
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import threading
import time
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Ether, get_if_list, wrpcap
from scapy.layers.http import HTTPRequest
from scapy.layers.dns import DNS, DNSQR
import queue
import json
import binascii
import re
from collections import defaultdict, deque


class PacketSnifferGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Packet Sniffer")
        self.root.geometry("1200x800")
        
        # Packet capture variables
        self.is_capturing = False
        self.capture_thread = None
        self.packet_queue = queue.Queue()
        self.packets_captured = 0
        self.filter_expression = ""
        self.selected_interface = None
        self.captured_packets = []  # Store actual packet objects
        
        # Statistics variables
        self.protocol_stats = defaultdict(int)
        self.traffic_stats = defaultdict(lambda: {'bytes': 0, 'packets': 0})
        self.bandwidth_history = deque(maxlen=60)  # Last 60 seconds
        self.dns_queries = []
        self.conversations = defaultdict(list)
        
        # Search variables
        self.search_term = ""
        self.filtered_packets = []
        self.packet_data_list = []  # Store packet data for search
        
        # Setup GUI
        self.setup_gui()
        
        # Start packet display updater
        self.update_packet_display()
    
    def setup_gui(self):
        # Main container with notebook for tabs
        main_frame = ttk.Frame(self.root, padding="5")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(1, weight=1)
        
        # Create notebook for tabs
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(5, 0))
        
        # Control Panel (top)
        self.setup_control_panel(main_frame)
        
        # Create tabs
        self.setup_packets_tab()
        self.setup_statistics_tab()
        self.setup_dns_tab()
        self.setup_conversations_tab()
        
        # Get available interfaces
        self.update_interface_list()
    
    def setup_control_panel(self, parent):
        """Setup the control panel with all controls"""
        control_frame = ttk.LabelFrame(parent, text="Control Panel", padding="10")
        control_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 5))
        control_frame.columnconfigure(0, weight=1)
        
        # First row - Main controls
        row1_frame = ttk.Frame(control_frame)
        row1_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 5))
        
        self.start_button = ttk.Button(row1_frame, text="Start Capture", command=self.start_capture)
        self.start_button.grid(row=0, column=0, padx=(0, 5))
        
        self.stop_button = ttk.Button(row1_frame, text="Stop Capture", command=self.stop_capture, state="disabled")
        self.stop_button.grid(row=0, column=1, padx=(0, 5))
        
        self.clear_button = ttk.Button(row1_frame, text="Clear", command=self.clear_display)
        self.clear_button.grid(row=0, column=2, padx=(0, 5))
        
        # Export buttons
        ttk.Button(row1_frame, text="Export JSON", command=self.export_json).grid(row=0, column=3, padx=(0, 5))
        ttk.Button(row1_frame, text="Export PCAP", command=self.export_pcap).grid(row=0, column=4, padx=(0, 5))
        
        # Second row - Interface and filters
        row2_frame = ttk.Frame(control_frame)
        row2_frame.grid(row=1, column=0, sticky=(tk.W, tk.E))
        
        # Interface selection
        ttk.Label(row2_frame, text="Interface:").grid(row=0, column=0, padx=(0, 5))
        self.interface_var = tk.StringVar()
        self.interface_combo = ttk.Combobox(row2_frame, textvariable=self.interface_var, width=20, state="readonly")
        self.interface_combo.grid(row=0, column=1, padx=(0, 10))
        
        # Filter input
        ttk.Label(row2_frame, text="Filter:").grid(row=0, column=2, padx=(0, 5))
        self.filter_var = tk.StringVar()
        self.filter_entry = ttk.Entry(row2_frame, textvariable=self.filter_var, width=30)
        self.filter_entry.grid(row=0, column=3, padx=(0, 10))
        self.filter_entry.insert(0, "ip or tcp or udp")
        
        # Search input
        ttk.Label(row2_frame, text="Search:").grid(row=0, column=4, padx=(0, 5))
        self.search_var = tk.StringVar()
        self.search_entry = ttk.Entry(row2_frame, textvariable=self.search_var, width=20)
        self.search_entry.grid(row=0, column=5, padx=(0, 5))
        self.search_entry.bind("<KeyRelease>", self.on_search)
        
        # View toggle buttons
        self.view_var = tk.StringVar(value="summary")
        ttk.Radiobutton(row2_frame, text="Summary", variable=self.view_var, value="summary", 
                      command=self.toggle_view).grid(row=0, column=6, padx=(5, 2))
        ttk.Radiobutton(row2_frame, text="Hex", variable=self.view_var, value="hex", 
                      command=self.toggle_view).grid(row=0, column=7, padx=(2, 5))
        
        # Status
        self.status_label = ttk.Label(row2_frame, text="Status: Ready")
        self.status_label.grid(row=0, column=8, padx=(10, 0))
    
    def setup_packets_tab(self):
        """Setup the main packets tab"""
        packets_frame = ttk.Frame(self.notebook)
        self.notebook.add(packets_frame, text="Packets")
        
        # Create paned window for packet list and details
        paned = ttk.PanedWindow(packets_frame, orient=tk.VERTICAL)
        paned.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        packets_frame.columnconfigure(0, weight=1)
        packets_frame.rowconfigure(0, weight=1)
        
        # Packet list frame
        list_frame = ttk.LabelFrame(paned, text="Captured Packets", padding="5")
        
        # Create Treeview for packet list
        columns = ("Time", "Source", "Destination", "Protocol", "Length", "Info")
        self.packet_tree = ttk.Treeview(list_frame, columns=columns, show="headings", height=15)
        
        # Define column headings and widths
        column_widths = {"Time": 140, "Source": 140, "Destination": 140, "Protocol": 70, "Length": 70, "Info": 300}
        for col in columns:
            self.packet_tree.heading(col, text=col)
            self.packet_tree.column(col, width=column_widths.get(col, 100))
        
        # Configure tags for color coding
        self.packet_tree.tag_configure("tcp", background="#E8F5E8")
        self.packet_tree.tag_configure("udp", background="#E8F0FF")
        self.packet_tree.tag_configure("icmp", background="#FFF0E8")
        self.packet_tree.tag_configure("arp", background="#F0E8FF")
        self.packet_tree.tag_configure("http", background="#FFE8E8")
        
        # Scrollbar for packet list
        packet_scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.packet_tree.yview)
        self.packet_tree.configure(yscrollcommand=packet_scrollbar.set)
        
        self.packet_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        packet_scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        list_frame.columnconfigure(0, weight=1)
        list_frame.rowconfigure(0, weight=1)
        
        # Bind selection event
        self.packet_tree.bind("<<TreeviewSelect>>", self.on_packet_select)
        
        # Packet details frame
        details_frame = ttk.LabelFrame(paned, text="Packet Details", padding="5")
        
        # Create notebook for different detail views
        self.details_notebook = ttk.Notebook(details_frame)
        self.details_notebook.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        details_frame.columnconfigure(0, weight=1)
        details_frame.rowconfigure(0, weight=1)
        
        # Summary view
        summary_frame = ttk.Frame(self.details_notebook)
        self.details_notebook.add(summary_frame, text="Summary")
        self.details_text = scrolledtext.ScrolledText(summary_frame, wrap=tk.WORD, height=10)
        self.details_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        summary_frame.columnconfigure(0, weight=1)
        summary_frame.rowconfigure(0, weight=1)
        
        # Hex view
        hex_frame = ttk.Frame(self.details_notebook)
        self.details_notebook.add(hex_frame, text="Hex Dump")
        self.hex_text = scrolledtext.ScrolledText(hex_frame, wrap=tk.NONE, height=10, font=("Courier", 9))
        self.hex_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        hex_frame.columnconfigure(0, weight=1)
        hex_frame.rowconfigure(0, weight=1)
        
        # Configure text tags
        self.details_text.tag_configure("header", font=("Courier", 10, "bold"))
        self.details_text.tag_configure("field", font=("Courier", 10))
        self.details_text.tag_configure("value", font=("Courier", 10, "italic"))
        
        self.hex_text.tag_configure("offset", font=("Courier", 9, "bold"))
        self.hex_text.tag_configure("hex", font=("Courier", 9))
        self.hex_text.tag_configure("ascii", font=("Courier", 9))
        
        # Add frames to paned window
        paned.add(list_frame, weight=2)
        paned.add(details_frame, weight=1)
    
    def setup_statistics_tab(self):
        """Setup the statistics tab"""
        stats_frame = ttk.Frame(self.notebook)
        self.notebook.add(stats_frame, text="Statistics")
        
        # Create paned window
        paned = ttk.PanedWindow(stats_frame, orient=tk.HORIZONTAL)
        paned.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=5, pady=5)
        stats_frame.columnconfigure(0, weight=1)
        stats_frame.rowconfigure(0, weight=1)
        
        # Protocol statistics
        proto_frame = ttk.LabelFrame(paned, text="Protocol Statistics", padding="10")
        self.proto_text = scrolledtext.ScrolledText(proto_frame, wrap=tk.WORD, height=15, width=30)
        self.proto_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        proto_frame.columnconfigure(0, weight=1)
        proto_frame.rowconfigure(0, weight=1)
        
        # Traffic statistics
        traffic_frame = ttk.LabelFrame(paned, text="Traffic Statistics", padding="10")
        self.traffic_text = scrolledtext.ScrolledText(traffic_frame, wrap=tk.WORD, height=15, width=30)
        self.traffic_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        traffic_frame.columnconfigure(0, weight=1)
        traffic_frame.rowconfigure(0, weight=1)
        
        # Bandwidth graph
        bandwidth_frame = ttk.LabelFrame(paned, text="Bandwidth Usage", padding="10")
        self.bandwidth_canvas = tk.Canvas(bandwidth_frame, height=200, bg="white")
        self.bandwidth_canvas.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        bandwidth_frame.columnconfigure(0, weight=1)
        bandwidth_frame.rowconfigure(0, weight=1)
        
        paned.add(proto_frame, weight=1)
        paned.add(traffic_frame, weight=1)
        paned.add(bandwidth_frame, weight=1)
    
    def setup_dns_tab(self):
        """Setup the DNS queries tab"""
        dns_frame = ttk.Frame(self.notebook)
        self.notebook.add(dns_frame, text="DNS Queries")
        
        # DNS queries list
        list_frame = ttk.LabelFrame(dns_frame, text="DNS Queries", padding="10")
        list_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=5, pady=5)
        dns_frame.columnconfigure(0, weight=1)
        dns_frame.rowconfigure(0, weight=1)
        
        columns = ("Time", "Query", "Type", "Response", "Source")
        self.dns_tree = ttk.Treeview(list_frame, columns=columns, show="headings", height=20)
        
        for col in columns:
            self.dns_tree.heading(col, text=col)
            self.dns_tree.column(col, width=150 if col != "Query" else 250)
        
        dns_scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.dns_tree.yview)
        self.dns_tree.configure(yscrollcommand=dns_scrollbar.set)
        
        self.dns_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        dns_scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        list_frame.columnconfigure(0, weight=1)
        list_frame.rowconfigure(0, weight=1)
    
    def setup_conversations_tab(self):
        """Setup the conversations tab"""
        conv_frame = ttk.Frame(self.notebook)
        self.notebook.add(conv_frame, text="Conversations")
        
        # Conversations list
        list_frame = ttk.LabelFrame(conv_frame, text="Host Conversations", padding="10")
        list_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=5, pady=5)
        conv_frame.columnconfigure(0, weight=1)
        conv_frame.rowconfigure(0, weight=1)
        
        columns = ("Host A", "Host B", "Protocol", "Packets", "Bytes", "Duration")
        self.conv_tree = ttk.Treeview(list_frame, columns=columns, show="headings", height=20)
        
        for col in columns:
            self.conv_tree.heading(col, text=col)
            self.conv_tree.column(col, width=120)
        
        conv_scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.conv_tree.yview)
        self.conv_tree.configure(yscrollcommand=conv_scrollbar.set)
        
        self.conv_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        conv_scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        list_frame.columnconfigure(0, weight=1)
        list_frame.rowconfigure(0, weight=1)
    
    def update_interface_list(self):
        """Update the list of available network interfaces"""
        try:
            interfaces = get_if_list()
            self.interface_combo['values'] = interfaces
            if interfaces:
                self.interface_var.set(interfaces[0])
                self.selected_interface = interfaces[0]
        except Exception as e:
            print(f"Error getting interfaces: {e}")
            self.interface_combo['values'] = ["Any"]
            self.interface_var.set("Any")
            self.selected_interface = None
    
    def on_search(self, event=None):
        """Handle search functionality"""
        self.search_term = self.search_var.get().lower()
        self.filter_packet_display()
    
    def filter_packet_display(self):
        """Filter packets based on search term"""
        # Clear current display
        self.packet_tree.delete(*self.packet_tree.get_children())
        
        # Re-add packets that match search
        for i, packet_data in enumerate(self.packet_data_list):
            if self.search_term in packet_data['info'].lower() or \
               self.search_term in packet_data['src'].lower() or \
               self.search_term in packet_data['dst'].lower() or \
               self.search_term in packet_data['protocol'].lower():
                self.add_packet_to_tree_from_data(packet_data, i)
    
    def toggle_view(self):
        """Toggle between summary and hex view"""
        selected_tab = self.details_notebook.select()
        tab_text = self.details_notebook.tab(selected_tab, "text")
        
        if self.view_var.get() == "hex" and tab_text != "Hex Dump":
            self.details_notebook.select(1)  # Select hex tab
        elif self.view_var.get() == "summary" and tab_text != "Summary":
            self.details_notebook.select(0)  # Select summary tab
    
    def start_capture(self):
        """Start packet capture"""
        if not self.is_capturing:
            self.filter_expression = self.filter_var.get()
            self.selected_interface = self.interface_var.get()
            self.is_capturing = True
            self.start_button.config(state="disabled")
            self.stop_button.config(state="normal")
            self.status_label.config(text="Status: Capturing")
            
            # Reset statistics
            self.protocol_stats.clear()
            self.traffic_stats.clear()
            self.bandwidth_history.clear()
            self.dns_queries.clear()
            self.conversations.clear()
            self.packet_data_list.clear()
            
            # Start capture thread
            self.capture_thread = threading.Thread(target=self.capture_packets, daemon=True)
            self.capture_thread.start()
    
    def stop_capture(self):
        """Stop packet capture"""
        if self.is_capturing:
            self.is_capturing = False
            self.start_button.config(state="normal")
            self.stop_button.config(state="disabled")
            self.status_label.config(text="Status: Stopped")
    
    def capture_packets(self):
        """Capture packets in separate thread"""
        try:
            iface = self.selected_interface if self.selected_interface and self.selected_interface != "Any" else None
            sniff(
                prn=self.process_packet,
                filter=self.filter_expression if self.filter_expression else None,
                iface=iface,
                store=False,
                stop_filter=lambda x: not self.is_capturing
            )
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Capture Error", f"Error starting capture: {str(e)}"))
            self.stop_capture()
    
    def process_packet(self, packet):
        """Process captured packet"""
        if self.is_capturing:
            # Add packet to queue for GUI update
            self.packet_queue.put((packet, time.time()))
            self.packets_captured += 1
            
            # Store packet for export
            self.captured_packets.append(packet)
            
            # Update statistics
            self.update_statistics(packet)
            
            # Track DNS queries
            self.track_dns_queries(packet)
            
            # Track conversations
            self.track_conversations(packet)
    
    def update_packet_display(self):
        """Update GUI with captured packets"""
        try:
            while not self.packet_queue.empty():
                packet, timestamp = self.packet_queue.get_nowait()
                self.add_packet_to_tree(packet, timestamp)
                self.update_statistics_display()
                
                # Update packet count
                self.packets_label.config(text=f"Packets Captured: {self.packets_captured}")
        except queue.Empty:
            pass
        
        # Schedule next update
        self.root.after(100, self.update_packet_display)
    
    def update_statistics(self, packet):
        """Update packet statistics"""
        # Protocol statistics
        if IP in packet:
            if TCP in packet:
                self.protocol_stats["TCP"] += 1
            elif UDP in packet:
                self.protocol_stats["UDP"] += 1
            elif ICMP in packet:
                self.protocol_stats["ICMP"] += 1
            else:
                self.protocol_stats[f"IP-{packet[IP].proto}"] += 1
        elif ARP in packet:
            self.protocol_stats["ARP"] += 1
        else:
            self.protocol_stats["Other"] += 1
        
        # Traffic statistics
        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst
            key = f"{src}->{dst}"
            self.traffic_stats[key]['bytes'] += len(packet)
            self.traffic_stats[key]['packets'] += 1
        
        # Bandwidth tracking
        current_time = time.time()
        self.bandwidth_history.append((current_time, len(packet)))
    
    def track_dns_queries(self, packet):
        """Track DNS queries and responses"""
        if DNS in packet and DNSQR in packet:
            query = packet[DNSQR].qname.decode('utf-8').rstrip('.') if hasattr(packet[DNSQR].qname, 'decode') else str(packet[DNSQR].qname)
            query_type = packet[DNSQR].qtype
            
            dns_info = {
                'time': datetime.now().strftime("%H:%M:%S.%f")[:-3],
                'query': query,
                'type': self.get_dns_type_name(query_type),
                'response': packet[DNS].an_count if packet[DNS].an_count > 0 else "No response",
                'source': packet[IP].src if IP in packet else "Unknown"
            }
            
            self.dns_queries.append(dns_info)
            self.update_dns_display()
    
    def track_conversations(self, packet):
        """Track conversations between hosts"""
        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst
            protocol = "TCP" if TCP in packet else "UDP" if UDP in packet else "ICMP" if ICMP in packet else "Other"
            
            # Create conversation key (sorted to ensure consistent ordering)
            conv_key = tuple(sorted([src, dst]))
            
            if conv_key not in self.conversations:
                self.conversations[conv_key] = {
                    'host_a': conv_key[0],
                    'host_b': conv_key[1],
                    'protocol': protocol,
                    'start_time': time.time(),
                    'packets': 0,
                    'bytes': 0
                }
            
            self.conversations[conv_key]['packets'] += 1
            self.conversations[conv_key]['bytes'] += len(packet)
            self.conversations[conv_key]['last_time'] = time.time()
            
            self.update_conversations_display()
    
    def get_dns_type_name(self, qtype):
        """Get DNS query type name"""
        dns_types = {
            1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 
            16: "TXT", 28: "AAAA", 33: "SRV"
        }
        return dns_types.get(qtype, f"TYPE{qtype}")
    
    def update_statistics_display(self):
        """Update statistics displays"""
        # Protocol statistics
        self.proto_text.delete(1.0, tk.END)
        total = sum(self.protocol_stats.values())
        for proto, count in sorted(self.protocol_stats.items(), key=lambda x: x[1], reverse=True):
            percentage = (count / total * 100) if total > 0 else 0
            self.proto_text.insert(tk.END, f"{proto}: {count} ({percentage:.1f}%)\n")
        
        # Traffic statistics
        self.traffic_text.delete(1.0, tk.END)
        for flow, stats in sorted(self.traffic_stats.items(), key=lambda x: x[1]['bytes'], reverse=True)[:10]:
            self.traffic_text.insert(tk.END, f"{flow}\n")
            self.traffic_text.insert(tk.END, f"  Packets: {stats['packets']}\n")
            self.traffic_text.insert(tk.END, f"  Bytes: {stats['bytes']}\n\n")
        
        # Bandwidth graph
        self.update_bandwidth_graph()
    
    def update_bandwidth_graph(self):
        """Update bandwidth usage graph"""
        self.bandwidth_canvas.delete("all")
        
        if len(self.bandwidth_history) < 2:
            return
        
        width = self.bandwidth_canvas.winfo_width()
        height = self.bandwidth_canvas.winfo_height()
        
        if width <= 1 or height <= 1:
            return
        
        # Calculate bandwidth per second
        current_time = time.time()
        recent_packets = [p for t, p in self.bandwidth_history if current_time - t < 60]
        
        if not recent_packets:
            return
        
        # Draw simple bar chart
        max_bandwidth = max(recent_packets) if recent_packets else 1
        bar_width = width / len(recent_packets)
        
        for i, packet_size in enumerate(recent_packets):
            bar_height = (packet_size / max_bandwidth) * (height - 20)
            x1 = i * bar_width
            y1 = height - bar_height
            x2 = (i + 1) * bar_width - 2
            y2 = height
            
            self.bandwidth_canvas.create_rectangle(x1, y1, x2, y2, fill="#4CAF50", outline="none")
    
    def update_dns_display(self):
        """Update DNS queries display"""
        for dns_info in self.dns_queries[-100:]:  # Show last 100 queries
            self.dns_tree.insert("", "end", values=(
                dns_info['time'], dns_info['query'], dns_info['type'],
                dns_info['response'], dns_info['source']
            ))
    
    def update_conversations_display(self):
        """Update conversations display"""
        self.conv_tree.delete(*self.conv_tree.get_children())
        
        for conv_key, conv_data in self.conversations.items():
            duration = conv_data.get('last_time', conv_data['start_time']) - conv_data['start_time']
            self.conv_tree.insert("", "end", values=(
                conv_data['host_a'], conv_data['host_b'], conv_data['protocol'],
                conv_data['packets'], conv_data['bytes'], f"{duration:.1f}s"
            ))
    
    def add_packet_to_tree(self, packet, timestamp=None):
        """Add packet to the tree view"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        
        # Extract packet information
        src = "Unknown"
        dst = "Unknown"
        protocol = "Unknown"
        length = len(packet)
        info = ""
        tag = ""
        
        # Ethernet layer
        if Ether in packet:
            src = packet[Ether].src
            dst = packet[Ether].dst
            info = f"MAC {src} -> {dst}"
        
        # IP layer
        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst
            protocol = packet[IP].proto
            
            if TCP in packet:
                protocol = "TCP"
                tag = "tcp"
                info = f"Port {packet[TCP].sport} -> {packet[TCP].dport}"
                if packet[TCP].flags & 0x02:  # SYN flag
                    info += " [SYN]"
                elif packet[TCP].flags & 0x11:  # FIN/ACK flags
                    info += " [FIN/ACK]"
            elif UDP in packet:
                protocol = "UDP"
                tag = "udp"
                info = f"Port {packet[UDP].sport} -> {packet[UDP].dport}"
            elif ICMP in packet:
                protocol = "ICMP"
                tag = "icmp"
                info = f"Type {packet[ICMP].type} Code {packet[ICMP].code}"
            else:
                protocol_map = {1: "ICMP", 6: "TCP", 17: "UDP"}
                protocol = protocol_map.get(packet[IP].proto, f"IP-{packet[IP].proto}")
        
        # ARP layer
        elif ARP in packet:
            protocol = "ARP"
            tag = "arp"
            src = packet[ARP].psrc
            dst = packet[ARP].pdst
            info = f"ARP {packet[ARP].op}"
        
        # HTTP layer
        if HTTPRequest in packet:
            tag = "http"
            info += f" HTTP {packet[HTTPRequest].Method.decode() if hasattr(packet[HTTPRequest].Method, 'decode') else str(packet[HTTPRequest].Method)} {packet[HTTPRequest].Host.decode() if hasattr(packet[HTTPRequest].Host, 'decode') else str(packet[HTTPRequest].Host)}"
        
        # Store packet data for search functionality
        packet_data = {
            'time': timestamp,
            'src': src,
            'dst': dst,
            'protocol': protocol,
            'length': length,
            'info': info
        }
        self.packet_data_list.append(packet_data)
        
        # Insert into tree with color coding
        item = self.packet_tree.insert("", "end", values=(timestamp, src, dst, protocol, length, info), tags=(tag,))
        
        # Store packet data for detailed view
        self.packet_tree.set(item, "packet_data", packet)
    
    def on_packet_select(self, event):
        """Handle packet selection in tree view"""
        selection = self.packet_tree.selection()
        if selection:
            item = selection[0]
            values = self.packet_tree.item(item, "values")
            packet = self.packet_tree.set(item, "packet_data")
            
            # Clear details text
            self.details_text.delete(1.0, tk.END)
            self.hex_text.delete(1.0, tk.END)
            
            # Display packet summary details
            self.display_packet_summary(packet, values)
            
            # Display hex dump
            self.display_hex_dump(packet)
    
    def display_packet_summary(self, packet, values):
        """Display packet summary details"""
        self.details_text.insert(tk.END, f"{'='*60}\n", "header")
        self.details_text.insert(tk.END, f"Packet Details - {values[0]}\n", "header")
        self.details_text.insert(tk.END, f"{'='*60}\n\n", "header")
        
        # Basic information
        self.details_text.insert(tk.END, f"Time: {values[0]}\n", "field")
        self.details_text.insert(tk.END, f"Source: {values[1]}\n", "field")
        self.details_text.insert(tk.END, f"Destination: {values[2]}\n", "field")
        self.details_text.insert(tk.END, f"Protocol: {values[3]}\n", "field")
        self.details_text.insert(tk.END, f"Length: {values[4]} bytes\n", "field")
        self.details_text.insert(tk.END, f"Info: {values[5]}\n\n", "field")
        
        # Detailed packet layers
        self.details_text.insert(tk.END, f"{'='*40}\n", "header")
        self.details_text.insert(tk.END, f"Packet Layers\n", "header")
        self.details_text.insert(tk.END, f"{'='*40}\n\n", "header")
        
        packet.show(dump=True)
        layers = str(packet.show(dump=True))
        self.details_text.insert(tk.END, layers, "value")
    
    def display_hex_dump(self, packet):
        """Display hex dump of packet"""
        if not packet:
            return
        
        # Convert packet to bytes
        packet_bytes = bytes(packet)
        
        # Create hex dump
        hex_dump = self.create_hex_dump(packet_bytes)
        
        # Display in hex text widget
        self.hex_text.insert(tk.END, hex_dump)
    
    def create_hex_dump(self, data, bytes_per_line=16):
        """Create hex dump string from binary data"""
        hex_dump = ""
        offset = 0
        
        while offset < len(data):
            # Get chunk of data
            chunk = data[offset:offset + bytes_per_line]
            
            # Offset
            hex_dump += f"{offset:08x}  "
            
            # Hex bytes
            hex_bytes = " ".join(f"{b:02x}" for b in chunk)
            hex_dump += hex_bytes.ljust(bytes_per_line * 3 - 1) + "  "
            
            # ASCII representation
            ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            hex_dump += ascii_str + "\n"
            
            offset += bytes_per_line
        
        return hex_dump
    
    def clear_display(self):
        """Clear all captured packets"""
        self.packet_tree.delete(*self.packet_tree.get_children())
        self.dns_tree.delete(*self.dns_tree.get_children())
        self.conv_tree.delete(*self.conv_tree.get_children())
        self.details_text.delete(1.0, tk.END)
        self.hex_text.delete(1.0, tk.END)
        self.proto_text.delete(1.0, tk.END)
        self.traffic_text.delete(1.0, tk.END)
        
        # Reset statistics
        self.captured_packets.clear()
        self.packet_data_list.clear()
        self.packets_captured = 0
        self.protocol_stats.clear()
        self.traffic_stats.clear()
        self.bandwidth_history.clear()
        self.dns_queries.clear()
        self.conversations.clear()
        
        self.packets_label.config(text="Packets Captured: 0")
    
    def export_json(self):
        """Export captured packets to JSON file"""
        if self.packets_captured == 0:
            messagebox.showwarning("Export", "No packets to export")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            initialfile=f"packets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        
        if filename:
            try:
                export_data = []
                
                for item in self.packet_tree.get_children():
                    values = self.packet_tree.item(item, "values")
                    packet_data = {
                        "time": values[0],
                        "source": values[1],
                        "destination": values[2],
                        "protocol": values[3],
                        "length": int(values[4]),
                        "info": values[5]
                    }
                    export_data.append(packet_data)
                
                with open(filename, 'w') as f:
                    json.dump(export_data, f, indent=2)
                
                messagebox.showinfo("Export", f"Packets exported to {filename}")
            except Exception as e:
                messagebox.showerror("Export Error", f"Error exporting packets: {str(e)}")
    
    def export_pcap(self):
        """Export captured packets to PCAP file"""
        if not self.captured_packets:
            messagebox.showwarning("Export", "No packets to export")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".pcap",
            filetypes=[("PCAP files", "*.pcap"), ("All files", "*.*")],
            initialfile=f"packets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
        )
        
        if filename:
            try:
                wrpcap(filename, self.captured_packets)
                messagebox.showinfo("Export", f"Packets exported to {filename}")
            except Exception as e:
                messagebox.showerror("Export Error", f"Error exporting packets: {str(e)}")
    
    def add_packet_to_tree_from_data(self, packet_data, index):
        """Add packet to tree from stored data (for search filtering)"""
        # Determine tag for color coding based on protocol
        tag = packet_data['protocol'].lower() if packet_data['protocol'].lower() in ['tcp', 'udp', 'icmp', 'arp', 'http'] else ""
        
        item = self.packet_tree.insert("", "end", values=(
            packet_data['time'], packet_data['src'], packet_data['dst'],
            packet_data['protocol'], packet_data['length'], packet_data['info']
        ), tags=(tag,))
        
        # Store the actual packet if available
        if index < len(self.captured_packets):
            self.packet_tree.set(item, "packet_data", self.captured_packets[index])


def main():
    """Main function to run the packet sniffer GUI"""
    root = tk.Tk()
    app = PacketSnifferGUI(root)
    
    try:
        root.mainloop()
    except KeyboardInterrupt:
        print("Application terminated by user")


if __name__ == "__main__":
    main()
