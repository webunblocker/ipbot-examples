// IPBot API Go Example
// https://ipbot.com/docs
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const BaseURL = "https://api.ipbot.com"

// IPInfo represents the full API response
type IPInfo struct {
	IP       string   `json:"ip"`
	Location Location `json:"location"`
	Network  Network  `json:"network"`
	Security Security `json:"security"`
	Meta     Meta     `json:"meta"`
}

type Location struct {
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	Region      string  `json:"region"`
	City        string  `json:"city"`
	Postal      string  `json:"postal"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	Timezone    string  `json:"timezone"`
}

type Network struct {
	ASN   string `json:"asn"`
	Org   string `json:"org"`
	Radar string `json:"radar"`
}

type Security struct {
	RiskScore    int      `json:"risk_score"`
	RiskReasons  []string `json:"risk_reasons"`
	UsageType    string   `json:"usage_type"`
	IsDatacenter bool     `json:"is_datacenter"`
	IsProxy      bool     `json:"is_proxy"`
	ThreatLevel  string   `json:"threat_level"`
	ThreatLists  []string `json:"threat_lists"`
}

type Meta struct {
	ProcessTimeUS int    `json:"process_time_us"`
	DataVersion   string `json:"data_version"`
	Engine        string `json:"engine"`
}

// APIError represents an error response
type APIError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// Client wraps HTTP client with timeout
type Client struct {
	httpClient *http.Client
}

// NewClient creates a new IPBot client
func NewClient() *Client {
	return &Client{
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// Lookup fetches IP information. Pass empty string for auto-detect.
func (c *Client) Lookup(ip string) (*IPInfo, error) {
	url := BaseURL
	if ip != "" {
		url = fmt.Sprintf("%s/%s", BaseURL, ip)
	}

	resp, err := c.httpClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var apiErr APIError
		if err := json.NewDecoder(resp.Body).Decode(&apiErr); err != nil {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("%s: %s", apiErr.Code, apiErr.Error)
	}

	var info IPInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, fmt.Errorf("decode error: %w", err)
	}

	return &info, nil
}

// IsHighRisk checks if IP exceeds risk threshold
func (info *IPInfo) IsHighRisk(threshold int) bool {
	return info.Security.RiskScore >= threshold
}

// IsDatacenterOrProxy checks if IP is from datacenter or proxy
func (info *IPInfo) IsDatacenterOrProxy() bool {
	return info.Security.IsDatacenter || info.Security.IsProxy
}

// FormatLocation returns a formatted location string
func (info *IPInfo) FormatLocation() string {
	loc := info.Location
	if loc.City != "" && loc.Country != "" {
		return fmt.Sprintf("%s, %s", loc.City, loc.Country)
	}
	return loc.Country
}

func main() {
	client := NewClient()

	// Auto-detect caller IP
	fmt.Println("=== Your IP ===")
	myIP, err := client.Lookup("")
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Printf("IP: %s\n", myIP.IP)
	fmt.Printf("Location: %s\n", myIP.FormatLocation())
	fmt.Printf("ISP: %s\n", myIP.Network.Org)
	fmt.Printf("Risk Score: %d\n", myIP.Security.RiskScore)
	fmt.Println()

	// Lookup specific IP
	fmt.Println("=== Google DNS (8.8.8.8) ===")
	googleDNS, err := client.Lookup("8.8.8.8")
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Printf("Location: %s\n", googleDNS.FormatLocation())
	fmt.Printf("ASN: %s (%s)\n", googleDNS.Network.ASN, googleDNS.Network.Org)
	fmt.Printf("Is Datacenter: %v\n", googleDNS.Security.IsDatacenter)
	fmt.Println()

	// Risk assessment
	fmt.Println("=== Risk Check ===")
	if googleDNS.IsHighRisk(50) {
		fmt.Printf("High risk! Reasons: %v\n", googleDNS.Security.RiskReasons)
	} else {
		fmt.Println("Low risk")
	}

	// Error handling
	fmt.Println("\n=== Error Handling ===")
	_, err = client.Lookup("invalid-ip")
	if err != nil {
		fmt.Printf("Expected error: %v\n", err)
	}
}
