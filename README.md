# Network Packet Sniffer

A comprehensive graphical network packet capture tool built with Python and Tkinter. This application provides a feature-rich interface for capturing, analyzing, and exporting network packets with advanced visualization and analysis capabilities.

## Features

### Core Functionality
- **Real-time Packet Capture**: Capture network packets in real-time with a graphical interface
- **Network Interface Selection**: Choose specific network interfaces for monitoring
- **Protocol Support**: Supports TCP, UDP, ICMP, ARP, HTTP, and DNS protocols
- **Advanced Packet Filtering**: Apply BPF-style filters to capture specific types of traffic
- **Search Functionality**: Search through captured packets by content, source, destination, or protocol

### Analysis & Visualization
- **Tabbed Interface**: Organized layout with separate tabs for different analysis views
- **Protocol-based Color Coding**: Visual distinction between different protocols in packet list
- **Hex Dump View**: Detailed hexadecimal representation of packet contents
- **Packet Details**: Comprehensive packet layer analysis and metadata
- **Real-time Statistics**: Live protocol distribution and traffic analysis
- **Bandwidth Monitoring**: Visual graph of network bandwidth usage over time
- **DNS Query Tracking**: Monitor and analyze DNS requests and responses
- **Conversation Tracking**: Track communication patterns between hosts

### Export Capabilities
- **JSON Export**: Export packet metadata to structured JSON format
- **PCAP Export**: Export raw packets to standard PCAP format for analysis in other tools
- **Flexible File Selection**: Choose export location and filename

### User Interface
- **Modern Design**: Clean, intuitive interface with organized controls
- **Responsive Layout**: Adjustable panes and resizable windows
- **Multiple View Modes**: Switch between summary and hex dump views
- **Status Monitoring**: Real-time capture status and packet count display

## Requirements

- Python 3.7 or higher
- Administrative/root privileges (required for packet capture)
- scapy library

## Installation

1. Clone this repository:
```bash
git clone https://github.com/yourusername/packet-sniffer.git
cd packet-sniffer
```

2. Install the required dependencies:
```bash
pip install -r requirements.txt
```

## Usage

1. **Run with Administrative Privileges**: 
   - On Windows: Right-click and "Run as administrator"
   - On Linux/macOS: Use `sudo python packet_sniffer.py`

2. **Select Network Interface**:
   - Choose the network interface you want to monitor from the dropdown
   - "Any" will monitor all available interfaces

3. **Start Capturing**:
   - Click "Start Capture" to begin packet capture
   - Use the filter field to specify what packets to capture (e.g., "tcp", "port 80", "host 192.168.1.1")

4. **Navigate Tabs**:
   - **Packets Tab**: Main packet list with color-coded protocols
   - **Statistics Tab**: Real-time protocol distribution and traffic analysis
   - **DNS Queries Tab**: Monitor DNS requests and responses
   - **Conversations Tab**: Track host-to-host communication patterns

5. **Analyze Packets**:
   - Click on any packet in the list to see detailed information
   - Switch between Summary and Hex Dump views in the details panel
   - Use the search field to filter packets by content, source, destination, or protocol

6. **Export Data**:
   - **Export JSON**: Save packet metadata to structured JSON format
   - **Export PCAP**: Export raw packets to standard PCAP format for analysis in other tools

7. **Monitor Statistics**:
   - View real-time protocol distribution percentages
   - Monitor top traffic flows by bytes and packets
   - Watch bandwidth usage graph update in real-time

## Filter Examples

- `tcp` - Capture only TCP packets
- `port 80` - Capture traffic on port 80
- `host 192.168.1.1` - Capture traffic to/from a specific host
- `tcp and port 443` - Capture TCP traffic on port 443
- `not port 22` - Capture all traffic except SSH

## GUI Controls

### Control Panel
- **Start Capture**: Begin packet capture on selected interface
- **Stop Capture**: Stop packet capture
- **Clear**: Clear all captured packets and reset statistics
- **Export JSON**: Save packet metadata to structured JSON format
- **Export PCAP**: Export raw packets to standard PCAP format
- **Interface Selection**: Choose network interface to monitor
- **Filter**: Apply BPF-style filter to captured packets
- **Search**: Filter displayed packets by content, source, destination, or protocol
- **View Toggle**: Switch between Summary and Hex Dump detail views

### Tabs
- **Packets**: Main packet capture list with color-coded protocols
- **Statistics**: Real-time protocol distribution and traffic analysis
- **DNS Queries**: Monitor DNS requests and responses
- **Conversations**: Track communication patterns between hosts

## Packet Information Display

The application displays the following information for each packet:
- **Time**: Capture timestamp with millisecond precision
- **Source**: Source IP/MAC address
- **Destination**: Destination IP/MAC address
- **Protocol**: Network protocol (TCP, UDP, ICMP, ARP, HTTP, DNS, etc.)
- **Length**: Packet size in bytes
- **Info**: Additional protocol-specific information (ports, flags, etc.)

### Color Coding
- **Green**: TCP packets
- **Blue**: UDP packets
- **Orange**: ICMP packets
- **Purple**: ARP packets
- **Red**: HTTP packets

## Advanced Features

### Hex Dump View
- Detailed hexadecimal representation of packet contents
- ASCII representation alongside hex values
- Offset indicators for easy navigation
- Useful for deep packet analysis and debugging

### Real-time Statistics
- **Protocol Distribution**: Live percentage breakdown of captured protocols
- **Traffic Analysis**: Top 10 traffic flows by bytes and packets
- **Bandwidth Monitoring**: Visual graph showing packet size distribution over time

### DNS Query Tracking
- Monitor DNS requests in real-time
- Track query types (A, AAAA, MX, etc.)
- Identify response patterns
- Source host identification

### Conversation Tracking
- Track communication between host pairs
- Monitor packet and byte counts per conversation
- Calculate conversation duration
- Protocol identification per conversation

## Security Notes

- This tool requires administrative privileges to capture network packets
- Only use on networks you own or have explicit permission to monitor
- Be aware of privacy laws and regulations in your jurisdiction
- The captured data may contain sensitive information

## Troubleshooting

### "Permission Denied" Error
- Make sure you're running the application with administrative/root privileges
- On Linux, you may need to use `sudo python packet_sniffer.py`

### No Packets Captured
- Check that you're connected to a network
- Verify your filter expression is correct
- Try removing the filter to capture all packets

### GUI Issues
- Make sure you have tkinter installed (comes with Python by default)
- On Linux, you might need: `sudo apt-get install python3-tk`

## Technical Details

- **GUI Framework**: Tkinter
- **Packet Capture**: Scapy library
- **Supported Protocols**: Ethernet, IP, TCP, UDP, ICMP, ARP, HTTP
- **Export Format**: JSON

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is open source and available under the MIT License.

## Disclaimer

This tool is for educational and legitimate network analysis purposes only. Users are responsible for ensuring compliance with applicable laws and regulations. The author is not responsible for any misuse of this software.

## Version History

- **v2.0.0**: Major enhancement release with advanced features
  - Added network interface selection
  - Implemented hex dump view for packet details
  - Added protocol-based color coding
  - Created real-time traffic statistics panel
  - Added search functionality for packet filtering
  - Implemented export to PCAP format
  - Added DNS query tracking and display
  - Created bandwidth monitoring graph
  - Added conversation tracking between hosts
  - Redesigned GUI with tabbed interface
  - Enhanced export capabilities with file selection dialogs

- **v1.0.0**: Initial release with basic packet capture and GUI functionality
