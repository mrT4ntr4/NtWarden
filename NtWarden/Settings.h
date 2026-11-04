#pragma once

#include "ProcessColor.h"


struct Settings {
	Settings();
	bool VmMode{false};
	bool ShowPet{false};
	bool ExtraViewports{true};

	enum ProcessColorIndex {
		NewObjects,
		DeletedObjects,
		Manageed,
		Immersive,
		Services,
		Protected,
		Secure,
		InJob,
	};

	std::vector<ProcessColor> ProcessColors;
};

