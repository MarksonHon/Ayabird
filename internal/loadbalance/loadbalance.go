package loadbalance

import (
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"

	"ayabird/internal/subscription"
)

// Strategy represents load balance strategy
type Strategy string

const (
	RoundRobin Strategy = "roundrobin"
	Random     Strategy = "random"
	LeastLoad  Strategy = "leastload"
)

// LoadBalancer manages load balancing across nodes
type LoadBalancer struct {
	strategy Strategy
	nodes    []subscription.Node
	counter  uint64
	mu       sync.RWMutex
	loads    map[string]int // Track load for each node
}

// NewLoadBalancer creates a new load balancer
func NewLoadBalancer(strategy Strategy) *LoadBalancer {
	return &LoadBalancer{
		strategy: strategy,
		nodes:    []subscription.Node{},
		counter:  0,
		loads:    make(map[string]int),
	}
}

// SetNodes sets the nodes for load balancing
func (lb *LoadBalancer) SetNodes(nodes []subscription.Node) {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	lb.nodes = nodes
	// Reset loads
	lb.loads = make(map[string]int)
	for _, node := range nodes {
		lb.loads[node.Name] = 0
	}
}

// GetNodes returns all nodes
func (lb *LoadBalancer) GetNodes() []subscription.Node {
	lb.mu.RLock()
	defer lb.mu.RUnlock()

	return lb.nodes
}

// SelectNode selects a node based on the strategy
func (lb *LoadBalancer) SelectNode() (*subscription.Node, error) {
	lb.mu.RLock()
	defer lb.mu.RUnlock()

	if len(lb.nodes) == 0 {
		return nil, fmt.Errorf("no nodes available")
	}

	switch lb.strategy {
	case RoundRobin:
		return lb.selectRoundRobin(), nil
	case Random:
		return lb.selectRandom(), nil
	case LeastLoad:
		return lb.selectLeastLoad(), nil
	default:
		return lb.selectRoundRobin(), nil
	}
}

// selectRoundRobin selects node using round-robin strategy
func (lb *LoadBalancer) selectRoundRobin() *subscription.Node {
	if len(lb.nodes) == 0 {
		return nil
	}

	index := atomic.AddUint64(&lb.counter, 1) % uint64(len(lb.nodes))
	return &lb.nodes[index]
}

// selectRandom selects node randomly
func (lb *LoadBalancer) selectRandom() *subscription.Node {
	if len(lb.nodes) == 0 {
		return nil
	}

	index := rand.Intn(len(lb.nodes))
	return &lb.nodes[index]
}

// selectLeastLoad selects node with least load
func (lb *LoadBalancer) selectLeastLoad() *subscription.Node {
	if len(lb.nodes) == 0 {
		return nil
	}

	minLoad := int(^uint(0) >> 1) // Max int
	var selectedNode *subscription.Node

	for i := range lb.nodes {
		node := &lb.nodes[i]
		load := lb.loads[node.Name]
		if load < minLoad {
			minLoad = load
			selectedNode = node
		}
	}

	if selectedNode != nil {
		lb.loads[selectedNode.Name]++
	}

	return selectedNode
}

// ReleaseNode decreases the load count for a node
func (lb *LoadBalancer) ReleaseNode(nodeName string) {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	if load, exists := lb.loads[nodeName]; exists && load > 0 {
		lb.loads[nodeName]--
	}
}

// GetStrategy returns current strategy
func (lb *LoadBalancer) GetStrategy() Strategy {
	return lb.strategy
}

// SetStrategy sets the load balance strategy
func (lb *LoadBalancer) SetStrategy(strategy Strategy) {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	lb.strategy = strategy
}

// GetLoadStats returns current load statistics
func (lb *LoadBalancer) GetLoadStats() map[string]int {
	lb.mu.RLock()
	defer lb.mu.RUnlock()

	stats := make(map[string]int)
	for name, load := range lb.loads {
		stats[name] = load
	}
	return stats
}
