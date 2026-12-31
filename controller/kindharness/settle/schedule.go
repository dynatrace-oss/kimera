package settle

import "fmt"

const shapesPerSlot = 3

// Slot is one deterministic coverage slot.
type Slot struct {
	Index  int      `json:"slot"`
	Noisy  bool     `json:"noisy"`
	Shapes []string `json:"shapes"`
}

func shapeName(prefix string, index int) string { return fmt.Sprintf("%s%02d", prefix, index) }

// Schedule assigns every shape at least two quiet and two noisy slots; the first half of
// the slots is quiet. The slot count derives from the manifest shape count.
func Schedule(shapes []string) ([]Slot, error) {
	n := len(shapes)
	if n < shapesPerSlot {
		return nil, fmt.Errorf("%d write shapes cannot fill a %d-shape slot", n, shapesPerSlot)
	}
	perCell := (2*n + shapesPerSlot - 1) / shapesPerSlot
	slots := make([]Slot, 0, 2*perCell)
	for index := range 2 * perCell {
		slot := Slot{Index: index, Noisy: index >= perCell}
		for offset := range shapesPerSlot {
			slot.Shapes = append(slot.Shapes, shapes[(shapesPerSlot*(index%perCell)+offset)%n])
		}
		slots = append(slots, slot)
	}
	return slots, nil
}
