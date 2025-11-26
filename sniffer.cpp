// sniffer.cpp
std::string timestamp = ts_now_str(header);
uint32_t pktlen = header->len;


// CSV line
outfile << "\"" << timestamp << "\",";
outfile << srcbuf << "," << dstbuf << ",";
outfile << src_port << "," << dst_port << ",";
outfile << proto_str << "," << pktlen << "\n";
}


void usage(const char *prog){
std::cerr << "Usage: " << prog << " -i <interface> -o <output_csv> [-f <bpf_filter>]\n";
}


int main(int argc, char *argv[]){
if(argc < 5){
usage(argv[0]);
return 1;
}
std::string dev;
std::string outcsv;
std::string bpf_filter = "";


for(int i=1;i<argc;i++){
if(strcmp(argv[i],"-i")==0 && i+1<argc){ dev = argv[++i]; }
else if(strcmp(argv[i],"-o")==0 && i+1<argc){ outcsv = argv[++i]; }
else if(strcmp(argv[i],"-f")==0 && i+1<argc){ bpf_filter = argv[++i]; }
}


if(dev.empty() || outcsv.empty()){
usage(argv[0]);
return 1;
}


char errbuf[PCAP_ERRBUF_SIZE];
bpf_u_int32 net; bpf_u_int32 mask;
if(pcap_lookupnet(dev.c_str(), &net, &mask, errbuf) == -1){
net = 0; mask = 0; // ignore
}


handle = pcap_open_live(dev.c_str(), BUFSIZ, 1, 1000, errbuf);
if(!handle){
std::cerr << "Failed to open device: " << errbuf << std::endl;
return 2;
}


struct bpf_program fp;
if(!bpf_filter.empty()){
if(pcap_compile(handle, &fp, bpf_filter.c_str(), 0, net) == -1){
std::cerr << "Failed to compile BPF filter\n";
} else {
if(pcap_setfilter(handle, &fp) == -1){
std::cerr << "Failed to set BPF filter\n";
}
}
}


outfile.open(outcsv, std::ios::out | std::ios::app);
if(!outfile.is_open()){
std::cerr << "Cannot open output file: " << outcsv << std::endl;
pcap_close(handle);
return 3;
}


// If file is empty, write header
outfile.seekp(0, std::ios::end);
if(outfile.tellp() == 0){
outfile << "timestamp,src_ip,dst_ip,src_port,dst_port,protocol,packet_len\n";
}


signal(SIGINT, stop_capture);
signal(SIGTERM, stop_capture);


std::cout << "Capturing on interface: " << dev << " — press Ctrl-C to stop" << std::endl;
pcap_loop(handle, 0, packet_handler, nullptr);


std::cout << "Stopping capture...\n";
outfile.close();
pcap_close(handle);
return 0;
}
