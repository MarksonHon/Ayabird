package api

import (
	"fmt"

	"ayabird/internal/core"
	"ayabird/internal/storage"
)

// TouchServer is the v2rayA-compatible server entry returned in /touch.
type TouchServer struct {
	ID          int64  `json:"id"`
	Type        string `json:"_type"`
	Name        string `json:"name"`
	Address     string `json:"address"`
	Net         string `json:"net"`
	PingLatency string `json:"pingLatency"`
	Connected   bool   `json:"connected"`
}

// TouchSubscription is the v2rayA-compatible subscription group.
type TouchSubscription struct {
	ID      int64         `json:"id"`
	Host    string        `json:"host"`
	Remarks string        `json:"remarks"`
	Info    string        `json:"info"`
	Status  string        `json:"status"`
	Servers []TouchServer `json:"servers"`
}

// TouchData is the full v2rayA-compatible payload for /touch responses.
type TouchData struct {
	Servers         []TouchServer       `json:"servers"`
	Subscriptions   []TouchSubscription `json:"subscriptions"`
	ConnectedServer interface{}         `json:"connectedServer"`
}

func nodeToTouchServer(node storage.NodeRecord, typeName string) TouchServer {
	address := node.Server
	if node.Port > 0 {
		address = fmt.Sprintf("%s:%d", node.Server, node.Port)
	}
	net := node.Protocol
	if net == "" {
		net = node.Type
	}
	return TouchServer{
		ID:          node.ID,
		Type:        typeName,
		Name:        node.Name,
		Address:     address,
		Net:         net,
		PingLatency: "",
		Connected:   false,
	}
}

// buildTouchData constructs the v2rayA-compatible touch payload from Ayabird's SQLite store.
// Manual nodes become touch.servers; URL-based subscription nodes become touch.subscriptions.
func buildTouchData(store *storage.Store, manager *core.Manager) (TouchData, error) {
	subs, err := store.ListSubscriptions()
	if err != nil {
		return TouchData{}, err
	}

	var manualSubID int64
	var nonManualSubs []storage.SubscriptionRecord
	for _, sub := range subs {
		if sub.Type == "manual" {
			manualSubID = sub.ID
		} else {
			nonManualSubs = append(nonManualSubs, sub)
		}
	}

	activeNodeID := store.GetActiveNodeID()

	// Manual nodes → touch.servers
	manualServers := make([]TouchServer, 0)
	if manualSubID > 0 {
		nodes, err := store.ListNodesBySubscriptionID(manualSubID)
		if err != nil {
			return TouchData{}, err
		}
		for _, node := range nodes {
			manualServers = append(manualServers, nodeToTouchServer(node, "server"))
		}
	}

	// URL subscription groups → touch.subscriptions
	touchSubs := make([]TouchSubscription, 0)
	for _, sub := range nonManualSubs {
		nodes, err := store.ListNodesBySubscriptionID(sub.ID)
		if err != nil {
			return TouchData{}, err
		}
		servers := make([]TouchServer, 0, len(nodes))
		for _, node := range nodes {
			servers = append(servers, nodeToTouchServer(node, "subscriptionServer"))
		}
		touchSubs = append(touchSubs, TouchSubscription{
			ID:      sub.ID,
			Host:    sub.Name,
			Remarks: sub.Name,
			Info:    fmt.Sprintf("%d servers", len(servers)),
			Status:  sub.UpdatedAt.Format("2006-01-02 15:04:05"),
			Servers: servers,
		})
	}

	// Build connectedServer reference for the active node.
	var connectedServer interface{} // nil = nothing connected
	if activeNodeID != 0 {
		for _, s := range manualServers {
			if s.ID == activeNodeID {
				connectedServer = []map[string]interface{}{
					{"_type": "server", "id": activeNodeID, "sub": 0, "outbound": "proxy"},
				}
				break
			}
		}
		if connectedServer == nil {
		outer:
			for i, sub := range touchSubs {
				for _, s := range sub.Servers {
					if s.ID == activeNodeID {
						connectedServer = []map[string]interface{}{
							{"_type": "subscriptionServer", "id": activeNodeID, "sub": i, "outbound": "proxy"},
						}
						break outer
					}
				}
			}
		}
	}

	return TouchData{
		Servers:         manualServers,
		Subscriptions:   touchSubs,
		ConnectedServer: connectedServer,
	}, nil
}
