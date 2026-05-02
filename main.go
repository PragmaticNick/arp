package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func main() {
	ifname := "eth0"
	handle, err := pcap.OpenLive(ifname, 65535, false, pcap.BlockForever)
	if err != nil {
		fmt.Printf("open live: %s\n", err.Error())
		os.Exit(1)
	}

	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()
		packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
		for packet := range packetSource.Packets() {
			if arpLayer := packet.Layer(layers.LayerTypeARP); arpLayer != nil {
				arp, _ := arpLayer.(*layers.ARP)

				if arp.Operation == layers.ARPReply {
					fmt.Printf("MAC: %s\n", net.HardwareAddr(arp.SourceHwAddress))
				}
			}
		}
	}()

	arp := layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   []byte{0xE8, 0xB0, 0xC5, 0x83, 0x61, 0xCF},
		SourceProtAddress: []byte{192, 168, 0, 14},
		DstHwAddress:      []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		DstProtAddress:    []byte{192, 168, 0, 10},
	}

	eth := layers.Ethernet{
		SrcMAC:       []byte{0xE8, 0xB0, 0xC5, 0x83, 0x61, 0xCF},
		DstMAC:       []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		EthernetType: layers.EthernetTypeARP,
	}

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{}

	err = gopacket.SerializeLayers(buffer, options, &eth, &arp)
	if err != nil {
		log.Fatal(err)
	}

	err = handle.WritePacketData(buffer.Bytes())
	if err != nil {
		log.Fatal(err)
	}

	wg.Wait()
}
